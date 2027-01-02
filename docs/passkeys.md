# kpa — passkeys

kpa signs in to websites with the passkeys stored in its databases, through
its browser extension ([`browser.md`](./browser.md)), once the user turns
passkeys on in the extension's settings. The extension's page script takes a
page's passkey requests, hands those kpa can answer to `kpa serve` over the
browser socket, and gives every other one back to the browser untouched. A
KeePass client creates the passkeys and kpa uses them, as it does TOTP seeds
and SSH keys.

This doc describes passkey sign-in as it is built, and is the place to start
before changing it: what is served, the path from a page to a signature
(§ 1), how a passkey is read from a database (§ 4), how a sign-in is approved
(§ 5), what the extension does (§ 6) and where each part of the code and its
tests lives (§ 11). Where a rule needs a reason, or an alternative was turned
down, it says why.

[`browser.md`](./browser.md) is the reference for the details a client of the
browser socket or a maintainer of the extension needs, and this doc points
there instead of repeating them: § 6.5 for the extension's rules, § 7.4 for
the wire, § 7.5 for the steps kpa takes, § 7.6 for the cache of hashes, § 8
for the settings and § 11 for the tests. What passkeys claim and accept is
[`threat-model.md`](./threat-model.md)'s (§ 10).

It follows the rules the SSH agent set ([`ssh-agent.md`](./ssh-agent.md)): a
database opts in, private keys never leave kpa, a use is approved on screen
unless the site's setting says otherwise, a locked database is unlocked on
demand, and a lock ends everything. Prompt timeouts and the screen-lock
rules are [`headless.md`](./headless.md) § 6.

## 1. What it is, and the path of a sign-in

- **Opt-in, in two places.** A database serves passkeys only with
  `serve_passkeys = true`, and the extension runs its passkey scripts only
  while the user has turned on `Sign in with passkeys from kpa` on its
  settings page (§ 6.1).
- **Sign-in only.** kpa answers `get`, a signature over the site's
  challenge. It never registers a passkey (§ 9).
- **The approval is the user's, on screen, by default.** A prompt names the
  site and the account, and doubles as the account picker. A per-site
  setting can ask once per unlock, or never (§ 5.3).
- **A locked database is unlocked on demand**, found by a cache of hashes of
  each passkey's site and credential id (§ 4.3).
- **A page that waits for a passkey** (passkey autofill) is answered only
  for a site whose `autofill` is on, with the prompt the site's button gets
  (§ 6.5).
- **The private key never leaves kpa.** Only assertions do (§ 4.2).
- **ES256, EdDSA and RS256**, through the RustCrypto crates the SSH agent
  already brings in. kpa implements no cryptography.

```
page ──── navigator.credentials.get ────▶ page script   (passkey-page.js, the page's world)
                                              │ DOM events
                                           relay         (passkey-relay.js, the extension's world)
                                              │ one connection for each request
                                           background    (passkey-background.js)
                                              │ native messaging
                                           kpa-browser-host
                                              │ kpa/browser, in the socket directory
                                           kpa serve: frontends::browser, the op passkey_sign_in
                                              │ gate, site check, candidates, locked databases on offer
                                           approval, unlock on demand   (prompt programs)
                                              │ passkeys::Assertion::sign
                                           the assertion, back up the same path
```

1. **The page script** takes the call if it asks for a passkey and nothing
   else, with options in a plain shape and no extension kpa can't answer.
   Every other call is the browser's own, with the arguments the page gave.
   A conditional call (a page that waits) is the browser's own at once and is
   also offered to kpa (§ 6.3, § 6.5).
2. **The relay** decides whether the document may ask at all (a secure
   context with an origin of its own, and no window of another origin above
   it), opens one connection to the background for the request, and holds a
   waiting request until its page is in front.
3. **The background** takes a connection only from this extension's relay,
   reads the frame's origin from the browser's record of the sender and the
   tab's from the tab, keeps one request of a tab at kpa at a time, and sends
   kpa a `passkey_sign_in` over native messaging (§ 6.2).
4. **The host** the browser starts for it relays the line to the browser
   socket, and while it waits for the answer watches its stdin, so that a
   page that ends its request ends kpa's prompt (§ 6.6).
5. **kpa** reads the gate, checks the origin against the site's id, finds the
   candidate passkeys of the unlocked databases and the locked databases
   that could add one, asks the user (an approval, an account to pick, a
   database to unlock) unless the site's `confirm` says there is nothing to
   ask, and signs in the unlock the passkey was found in (§ 5).
6. **The page script** turns an assertion into the `PublicKeyCredential` the
   page expected, a refusal into a `NotAllowedError`, and anything else into
   the browser's own `get` (§ 6.6).

## 2. Use cases

**Served**, in a browser that has the extension with passkeys turned on:

- The site's "sign in with a passkey" button, with or without a username
  typed first, as the only factor or as a second one.
- Passkey autofill: a page that waits for a passkey, for the sites whose
  `autofill` is on (§ 6.5).

And in a terminal, with or without a browser: which passkeys the databases
hold, and which of them kpa can serve (`kpa passkeys`, § 7).

**Not served**

Each of these goes to the browser, which handles it as it would without
kpa.

- **Creating a passkey.** Registration happens in a KeePass client (§ 9).
- **More than a signature.** WebAuthn extensions such as `prf` (a site
  deriving an encryption key from the passkey) and `largeBlob` get no
  output from kpa. A site that needs one falls back or fails.
- **A sign-in from outside the desktop**, such as a browser in a remote
  desktop session, and any request while the screen is locked
  ([`headless.md`](./headless.md) § 3).
- **A request from a frame** of another origin than the page's, a document
  whose origin is opaque, and a site id that isn't the page's host or one
  of its parent domains (WebAuthn's related origins) (§ 6.4).
- **Browsers the extension doesn't serve**: a browser without it or with
  passkeys off, a Flatpak or Snap browser ([`browser.md`](./browser.md)
  § 9.5), an application that embeds a browser engine. And other programs
  that use passkeys, such as `libfido2`'s tools.
- **Passkeys kpa can't read**: an algorithm outside the three above, or a
  key that doesn't parse (§ 4.1). `kpa passkeys` says which and why.

**Machines without kpa** keep their KeePass client's browser integration
over the same synced database. kpa changes nothing in the file.

## 3. Why the browser extension, and why an opt-in

A password manager reaches a browser at one of three layers:

| Route | How it works | For kpa |
| --- | --- | --- |
| Browser extension and native host | The extension replaces the page's `navigator.credentials` calls and forwards them to a local program | kpa's own, already there for logins. A request kpa doesn't answer goes to the browser |
| OS credential service | The browser asks a system service, which asks a registered provider | Linux's (`credentialsd`, the experimental Credential portal) has no provider interface a password manager can implement, and no browser calls it without an extension. macOS's provider is a credential provider extension in a signed app bundle, with an entitlement Apple grants to paid developer accounts ([`browser.md`](./browser.md) § 3), which kpa doesn't have. A request kpa hands back goes to the browser, which on a Mac asks iCloud Keychain and the user's other authenticators |
| Emulated security key | A virtual USB HID device speaks CTAP2 | Works with unmodified browsers, as a security key only |

kpa takes the first. The emulated key, turned down, would serve programs
other than browsers, at these costs:

- **No autofill.** A browser lists passkeys under a username field only
  from authenticators it can query silently, and it asks no USB key.
- **A system-level grant.** Creating the device needs `/dev/uhid`, which
  creates any HID device, a keyboard included, and which only root opens
  by default.
- **Refusals chosen around each browser.** A key that is always plugged in
  can't answer CTAP's "no credential", which ends the whole request in
  Chromium, hardware keys included, nor "denied", which Firefox answers by
  asking again with no limit. And Firefox with a hardware key also plugged
  in signs in with whichever key is touched, which an emulated key never
  is.
- **A device the system hands to whoever is at the seat**, so the key would
  have to come and go with the display session.
- **Code of kpa's own** for the USB transport, CTAP2 and its CBOR, all
  input from any process that opens the device.

Chromium also gives extensions a call that receives every WebAuthn request
the browser handles (`webAuthenticationProxy`), made for remote desktops.
Once an extension attaches, the browser handles no request itself, so none
could go to a hardware key, and Firefox has nothing like it.

**Why an opt-in.** The extension fills logins with no access to any site,
and runs nothing in a page until the user opens the popup on its tab
([`browser.md`](./browser.md) § 3). Its one exception is the badge, an
opt-in too, whose script reads a page and changes nothing in it. A passkey
request can't wait for the popup: a site asks for a passkey from its own
scripts, often as the page loads, and only a script the extension put in
the page before them can take the request. So passkeys need access to
every site, and the user grants it only if they want passkeys from kpa.
Turned on, passkeys cost:

- **The site-access warning.** The browser asks the user to let the
  extension read and change every site, unless the badge has that access
  already.
- **Pages can tell the extension is installed.** The calls the page script
  replaces aren't the browser's own, and the script runs in the page's own
  world.
- **A page can start a passkey request.** For a site kpa has no passkey
  for, the answer is the browser's own dialog; for one it has, kpa's
  prompt, by default. A page still can't list or fill logins (§ 6.2).
- **A page script that stands in for a browser API.** Sites test against
  it, so the script follows WebAuthn as it changes.
- **The origin check is kpa's.** For a security key the browser checks a
  site's id against the page; here kpa does, with the origin the browser
  gave the extension (§ 6.4).
- **One passkey extension per browser profile.** Another extension that
  replaces the same call, as a KeePass client's own does, takes it from
  kpa's or loses it, depending on which installs its replacement last.

Turning passkeys on after installing, rather than asking for every site at
install, leaves a user who wants only logins with the extension
[`browser.md`](./browser.md) describes, and its claims. A switch of their
own, over the access the badge uses, leaves a user who wants the count and
no passkeys with a script that changes nothing in a page. A second
extension for passkeys would do the same at the cost of a second package
to sign and install.

## 4. Passkeys in a database

### 4.1 What kpa reads

KeePass clients store a passkey as string attributes on an ordinary entry.
There is no written standard; the names and encodings below are the ones
the clients share.

| Attribute | Content |
| --- | --- |
| `KPEX_PASSKEY_RELYING_PARTY` | The site's id (`github.com`), as text |
| `KPEX_PASSKEY_CREDENTIAL_ID` | The credential id, base64url. An entry that has the older `KPEX_PASSKEY_GENERATED_USER_ID` uses that instead |
| `KPEX_PASSKEY_PRIVATE_KEY_PEM` | The private key, PKCS#8 |
| `KPEX_PASSKEY_USER_HANDLE` | The user handle the site gave the account, base64url |
| `KPEX_PASSKEY_USERNAME` | The account name. An entry that has the older `KPXC_PASSKEY_USERNAME` uses that instead |
| `KPEX_PASSKEY_FLAG_BE`, `KPEX_PASSKEY_FLAG_BS` | The backup-eligible and backed-up flags: `1` or `true`, in any case, is set, a missing attribute is set too, and BS is only ever set with BE |

A database opts in with `serve_passkeys = true` (§ 7). `passkeys::scan` reads
it, for `kpa passkeys` and for the cache of hashes when it unlocks, and
`passkeys::answering` reads it for one request. The rules are the same:

1. Look at current entries only: no history, and nothing in the recycle
   bin.
2. Pick the entries that have a relying party, a credential id, a user
   handle and a private key. An entry holds one passkey, and it may be a
   login entry too, with a password and a TOTP seed next to it. The
   entry's group, title, URL and tags play no part.
3. Decode each one. base64url is read with or without padding, and
   standard base64 is accepted. The private key is read with or without its
   `BEGIN`/`END` lines and with any line breaks, since clients differ.
4. Read the algorithm from the key itself: ES256 (P-256), EdDSA (Ed25519)
   or RS256 (RSA, 2048 bits or more).
5. Skip what can't be served, each with its reason (`SkipReason`): an
   attribute that doesn't decode, a credential id over 1023 bytes or a user
   handle over 64 (WebAuthn's limits), another algorithm, a shorter RSA key,
   a key too large to read, a relying party that isn't a host name in the
   form a browser gives one (lower case, no trailing dot, labels as
   [`browser.md`](./browser.md) § 4.1 reads them), or is an IP address. Such
   a relying party could never equal a page's. Each is logged at `debug` by
   its entry's uuid when its database unlocks, and listed by `kpa passkeys`.

A request reads an entry in two steps. Its attributes, which are all
shareable, say whether the entry is a passkey for the site (the site's id is
the request's, byte for byte, and the credential id is on the allow list if
there is one). Only then is the private key revealed and parsed, to know it
signs, and it is dropped at once. So a request for one site reveals no
private key of another's.

A credential id found in two opted-in databases is served from the first in
config order of those unlocked, and a locked database isn't offered for a
credential an unlocked one already serves (§ 5.2).

**The account name** kpa shows is the passkey's username, else the entry's
username, else the entry's title: the first of them that has a value the
user didn't mark protected. A passkey with none is shown by its entry's
uuid. It is entry content, escaped and length-capped like the rest (T-13).

**What kpa shows of a passkey** is its site's id and its account name, in
`kpa passkeys` and in the prompts. The site's id shown in a prompt is the
request's, which equals the entry's. `kpa passkeys` leaves out a site's id
the user marked protected, as `list` leaves out a protected title, and
matching reads it all the same. The threat model counts both as entry
metadata (A-3), as it does an entry's URL and username, though a custom
field's value is secret content (A-2) in general.

**Authorization lives in config, not in the database**, as for SSH keys. A
database's content decides which passkeys exist. Config decides whether the
database is served at all and how each site is approved. No database content
can exempt a passkey from approval.

### 4.2 The private key stays in

`databases` hands out the attribute that holds a passkey's private key as
a derive-only value (`Value::DeriveOnly`), as it does a TOTP seed and an
attachment ([`threat-model.md`](./threat-model.md) G-3), in every database,
opted in or not. So `list` leaves it out of an entry's `fields`, a `copy`
that names it answers `field_empty`, and the one reader the build allows is a
helper in `passkeys::find`, under the `#[allow(clippy::disallowed_methods)]`
that says what it derives. It hands the text to `passkeys::key`, which
parses a key from it.

kpa parses the key for each signature and zeroizes the parsed copy
afterwards, and clears the stack the parse and the signature used
(`stack_wipe`, T-22). The scan at unlock and `kpa passkeys` parse every passkey's key,
to know its algorithm and that it signs, and drop each at once. The crates
wipe a key as far as they go: `rsa` leaves copies of the primes it
precomputes with (`passkeys/key.rs`, T-22, NG-4). Nothing about a passkey is
kept between requests beyond what the unlocked database already holds, so a
lock has no key cache to clear.

### 4.3 The cache of hashes

After each unlock of a database that serves passkeys, kpa writes
`kpa/passkeys/<database>` under the cache directory (`$XDG_CACHE_HOME` on
Linux, `~/Library/Caches` on a Mac), where `<database>` is the config
name, mode 0600, through the writer the SSH key cache shares
(`cache_file`). For each passkey kpa can sign with, the file holds one line
of two SHA-256 hashes: of the relying party's id, and of the credential id.
No site name, account name or entry title is in it. While a database is
locked, this file is how kpa knows that a request is for one of its
passkeys (§ 5.2), and how many passkeys `kpa passkeys` says a locked
database held (§ 7). A lock leaves it, and the next unlock replaces it. Its
format, what a stale or missing file means and how it is read are
[`browser.md`](./browser.md) § 7.6's.

The hash of a site's id is no secret: it is in every assertion the site
receives. What the file gives its reader is a way to test a guessed site
name against it, and the number of passkeys. The credential id is hashed
because clients store it as a protected value, and equality is all the
lookup needs. Tampering with the file needs the user's uid, and the most it
does is offer the database's unlock for a site it has no passkey for.

## 5. Signing in

### 5.1 Situations

| # | Situation | Database unlocked | Database locked |
| --- | --- | --- | --- |
| P1 | Sign-in to a site with one passkey | The confirm prompt, unless the site's `confirm` says otherwise, then the signature | The password prompt naming the site, then as unlocked. A user who dismisses that prompt gets the browser's own dialog |
| P2 | Sign-in to a site with several accounts | The account prompt | The password prompt, then the account prompt |
| P3 | Sign-in to a site with passkeys in two databases, one of them locked | The account prompt: the unlocked database's accounts, and a line to unlock the other | Picking that line raises the password prompt, then as unlocked |
| P4 | Passkey autofill: a page that waits for a passkey | With `autofill` on for the site, as P1 to P3 once the tab is in front. Without it, the browser handles it | With `autofill` on, the password prompt, then as unlocked |
| P5 | A site kpa holds no passkey for | The browser handles it, with no prompt from kpa | The same: the cache has no hash for it |
| P6 | A registration | The browser handles it (§ 9) | The same |
| P7 | Screen locked, or the browser outside the desktop | kpa asks nothing and signs nothing; the browser handles the request | The same |
| P8 | Another program that reaches kpa's socket | Indistinguishable from P1, for whatever origin it claims | Indistinguishable from P1 |
| P9 | A browser without the extension, with passkeys off, or that can't start the host | The browser handles everything | The same |

### 5.2 Which passkey answers

The extension's request names the page's origin and the site's id (its
relying party id), carries the challenge to sign, and may list the
credential ids the site accepts (the allow list, sent when the site already
knows the account). It also says whether the page asked for a passkey now
or waits for one (§ 6.5). [`browser.md`](./browser.md) § 7.5 has the steps
kpa takes for it, in the order the code takes them (`Api::passkey_sign_in`,
`frontends/browser/passkeys/sign_in.rs`). Their order has reasons:

- **The gate comes first.** A request from outside the desktop, or while the
  display session isn't active and unlocked, is answered before anything of
  any database is read, and the page script hands it to the browser.
- **The origin check comes before the database** (§ 6.4, `site.rs`). A request
  that fails it goes back to the browser, which refuses it or serves it by its
  own rules, whatever the database holds.
- **Candidates are exact** (`candidates.rs`). They are the passkeys of the
  unlocked, opted-in databases whose site id equals the request's, byte for
  byte, and whose credential id is on the allow list if there is one. There
  is no subdomain or suffix matching: the site's id is what the passkey was
  made for. At most 20 are kept. For a request that waits, only the databases
  that have `autofill` on for the site count.
- **A locked database is offered beside the unlocked ones** (`locked.rs`),
  not only when they have nothing for the site: the account this sign-in is
  for may be in either, and only the user knows which. kpa can't name a
  locked database's accounts, so its line names the database. One whose
  cached passkeys for the site are all candidates already has nothing to
  add, and isn't offered, and nor is one whose unlock someone else is doing.
- **With neither, kpa asks nothing.** The extension sends kpa every site's
  passkey requests, so a site kpa has nothing for must see no kpa: no
  prompt, and no line in the log above `debug`.
- **An unlock approves nothing.** Answering the password prompt gives kpa the
  database. The request then goes on with that database's passkeys alone,
  and the approval its `confirm` asks for follows (§ 5.3). The question says
  what the unlock is for: `Unlock database personal to sign in to
  github.com?`.
- **A dismissed password prompt that was the first and only question is the
  browser's.** A user who is shown a password prompt for a sign-in and
  dismisses it has declined kpa for this site, and gets the browser's own
  dialog, where a refusal would end the request with an error even though
  the site may also have the user's hardware key or phone. An unlock the user
  picked from the account prompt, which offered `Use another authenticator`,
  is a refusal when dismissed, as is every other way an unlock ends: a
  timeout, a lock, a wrong password, a prompt that couldn't run.
- **The signature is made in the unlock the passkey was found in.** A
  database that locked since the approval, or locked and unlocked again, is a
  refusal: an approval can't be kept in an unlock it wasn't given in.

**Unlock on demand** is the unlock `kpa unlock` runs, with the same
`password_prompt` in the same queue, and the four steps every front end
follows ([`design.md`](./design.md) § Unlocking): take the database's unlock
and its token, check the browser socket's gate, ask, finish
(`frontends/browser/unlock.rs`, shared with the popup's unlock).

### 5.3 Approval

A per-site setting, `confirm`, decides when a sign-in asks:

- `"always"` (default): every sign-in asks.
- `"once"`: the first sign-in with a passkey after each unlock asks. The
  approval holds until the database locks, and is for that passkey, not for
  the site's other accounts (`grants.rs`).
- `"never"`: a sign-in never asks.

With more than one choice, candidates or locked databases on offer, the
account prompt always appears, whatever their `confirm`: choosing is the
question. So `"once"` and `"never"` change something only where one
passkey can answer and no locked database is on offer. An account picked
from the prompt is approved, and with `"once"` the grant is kept for that
passkey.

An unlock on demand approves nothing, so after it a `"once"` passkey asks,
since nothing of it was approved in an unlock that has just begun, and a
`"never"` passkey is signed with as soon as the password is typed.

`confirm` is the one approval rule, for a request from the site's button
and for one from a page that waits (§ 6.5). kpa can't tell a click on the
button from a page that asks as it loads: the page chooses how it asks,
and a rule for each way would let it choose the weaker. An override is for
a site's id, and a page may name a parent domain of its host as its site
(§ 6.4), so `confirm = "never"` for `github.com` also covers a page on
`gist.github.com`, or on any host under it.

**The prompt.** `passkeys.confirm_prompt` is an argv with the contract of
the SSH agent's `confirm_prompt` ([`ssh-agent.md`](./ssh-agent.md) § 6.7):
kpa writes the choices on stdin, one per line, and reads the chosen line
from stdout. A non-zero exit, or any other output, means deny. The question
is in `KPA_PROMPT_MESSAGE` and its pieces in `KPA_PROMPT_DATA`. One program
can serve both `confirm_prompt` settings, this one and the SSH agent's. It is
required once a database has `serve_passkeys = true`: without it `kpa serve`
refuses to start. The questions and what each line means are made together in
`prompts.rs`.

| Request | Message | Choices |
| --- | --- | --- |
| One candidate | `Approve sign-in to github.com as "alice"?` | `Allow`, `Use another authenticator`, `Deny` |
| Several candidates, or locked databases on offer | `Sign in to github.com with which account?` | One line per account, `alice [personal]`, one per locked database, `Unlock work`, then `Use another authenticator` and `Deny` |
| A page that waits | The same two messages | The same lines, without `Use another authenticator` |

The prompt lists at most 20 accounts and makes every line distinct, so none
can equal `Deny`; the answer is matched against the lines kpa wrote, never
parsed ([`browser.md`](./browser.md) § 7.5).

**`Use another authenticator`** hands the request back to the browser, as
if kpa had no passkey for the site: the extension takes every request
before the browser does, so this is how a site that also has the user's
hardware key or phone reaches them. A page that waits isn't offered it: a
`Deny` leaves the page waiting on the browser, which is the same thing
(§ 6.5). Nor is a sign-in that asks nothing, since no prompt shows one: for a
site whose passkey is also on a hardware key, the user takes the override off
for the browser to be asked.

`KPA_PROMPT_DATA` ([`design.md`](./design.md) § Configuration and
logging) has, beside `v`, `site`, the site's id; `accounts`, a list of
`{"name", "database"}` in the order of the lines (one element for an
Allow/Deny prompt); and `unlock`, the names of the locked databases on
offer, in the order of their lines after the accounts'. The approval of one
passkey has `database` too, the name of the database that holds it as the
config gives it, as every prompt about one database does; a choice has none,
since each account names its own. The password prompt has `database` and
`site`, as the browser's own password prompt does. Every string is made
display-safe as the other prompts' are, and each has its own length budget.
The site's id is never cut.

**Where prompts may appear.** On screen only, behind the browser socket's
gate: a requester on the desktop while the display session is active and
unlocked ([`browser.md`](./browser.md) § 5.5). The requester is the host
the browser starts, which runs in the browser's cgroup (on a Mac, its audit
session). A request the gate
turns away goes back to the browser (§ 5.2), and an unlock reads the gate
again once it has its token, the order every unlock keeps. There is no
pending list and no approval from a terminal. A prompt is ended by its
timeout (`password_prompt_timeout` for the unlock,
`passkeys.confirm_prompt_timeout` for the approval), by a lock of its
database, and by the page or the browser ending the request (§ 6.6).
Password and confirm prompts share the one prompt queue, with the SSH
agent's, the browser's and `kpa unlock`'s.

### 5.4 The assertion

kpa answers with one assertion, for the passkey the approval picked
(`passkeys::Assertion::sign`, `client_data.rs`):

- **Client data**: the JSON object the site checks, written by kpa: the
  type `webauthn.get`, the challenge, the page's origin as kpa checked it,
  and `crossOrigin` false, in the order and form WebAuthn's serialization
  gives. Its SHA-256 is the hash the signature covers.
- **Authenticator data**: the SHA-256 of the site's id, the flags, and a
  signature counter of 0. Passkeys that sync between devices report 0
  always and sites accept it, so no sign-in needs a write.
- **Flags**: user present and user verified are both set on every sign-in.
  Backup-eligible and backed-up come from the entry (§ 4.1), so a site sees
  the same flags from kpa as from the client that made the passkey.
- **The signature** over the authenticator data and the client data's
  hash: ASN.1 DER for ES256, the raw 64 bytes for EdDSA, PKCS#1 v1.5 with
  SHA-256 for RS256.
- **The user handle**, from the entry.

The extension gives the page these with the credential id, as the
`PublicKeyCredential` a browser would: attachment `platform`, as KeePass
clients' extensions report. `getClientExtensionResults()` is `{}`, or
`{appid: false}` for a site that sent `appid`.

**What "user verified" rests on.** Sites that accept a passkey as the only
factor require the flag. kpa's basis is the unlocked database: the user
gave its master password for this unlock, and the database has been under
kpa's lock policy since. kpa doesn't verify the user again for each
sign-in, and with `"once"` or `"never"` it sets both flags without asking
anything. KeePass clients set them the same way.

### 5.5 Lock, idle and the log

- **Lock** drops the database's `"once"` grants, kills a prompt on
  screen for it, and refuses a sign-in whose database locked after it was
  approved.
- **Freshness.** The freshness guard runs before each read of a database,
  as it does for `copy` (G-8).
- **Idle.** A sign-in the user approved on screen resets its database's
  idle timer. One that asked nothing (`"once"` already approved, `"never"`)
  doesn't, and neither does a refusal: nothing that can reach the socket
  keeps a database unlocked without a person answering.
- **The notification.** A sign-in that was signed notifies the user
  (`Passkey used`: the site's id, the database and how it was
  approved, never the account, the entry's title or the credential id),
  unless the user answered the approval or picked an account on screen or
  with Touch ID and the config says `when = "unasked"`, its default. A site
  whose `confirm` is `"never"`, or `"once"` and approved already, notifies.
  A refusal notifies nothing. With the screen locked the notification is
  its headline alone (`docs/design.md` § Notifications).
- **The log** has one line for each sign-in that was signed and each that
  was refused: the site's id, the databases, the outcome, and whether it
  asked. Never the account name, the entry's title or the credential id. A
  request kpa hands back to the browser, or whose requester left, is
  logged at `debug` only, and without its site: with passkeys on, the
  extension sends kpa every site's passkey requests, and the log is no
  record of them ([`browser.md`](./browser.md) § 5.7).

## 6. In the browser extension

### 6.1 Turning passkeys on

[`browser.md`](./browser.md) § 5.8 and § 6.5 have the mechanics. The
design:

- **The switch.** The extension's settings page has a second switch, `Sign in
  with passkeys from kpa`, with a note on what it allows. It is off by
  default.
- **The access is the badge's.** Passkeys need the extension's optional
  host permissions, `http://*/*` and `https://*/*`, which the manifest
  declares for the badge. Turning either switch on asks the browser for
  them if they aren't held, in the click's own turn, and the browser shows
  its own prompt. Turning one off gives them back only if the other is off
  too.
- **Two settings.** One grant can't say which of the two the user turned
  on, so each switch is a setting in the extension's local storage, `badge`
  and `passkeys`. A feature runs while its setting is on and the access is
  held, and its switch shows exactly that. A click stores both settings as
  the page shows them, before it asks for the access, so the background,
  which hears of the access from the browser, starts only what the user
  turned on; a request the user declines puts them back. With no `badge`
  setting stored, held access means the badge, so an install that holds the
  access and has had no click on either switch shows its badge and no
  passkeys.
- **The scripts.** While passkeys run, the background keeps the page script
  and its relay (§ 6.2) registered for every `https` page, and for the
  `http` pages of `localhost` and the names under it, in every frame, at
  `document_start`. Turning passkeys off unregisters them and tells the
  relays in open pages to stop: from then on their pages' requests are the
  browser's. A page that was open when passkeys were turned on gets the
  scripts at its next load, since the page script has to be there before the
  page's own.
- **Narrowed access.** Chromium lets the user keep an extension to some
  sites, or to a click on its button. The scripts then run only where the
  browser lets them, and the other sites' passkey requests stay the
  browser's.

The manifest declares the optional host permissions, which are the badge's
and passkeys' to share, and `storage`, for the settings and for the pick that
carries over ([`browser.md`](./browser.md) § 5.4). It declares no content
script, so installing or updating the extension asks the user for nothing
more. The popup lists logins and no passkey, and the find and fill scripts
and the badge's content script know nothing of passkeys.

### 6.2 What runs where

The diagram of § 1 has the path. Each piece does one thing:

- **The page script** (`passkey-page.js`) runs in the page's own JavaScript
  world, before any of the page's scripts (a content script in the main
  world, at `document_start`). It replaces the call of § 6.3, keeps the
  browser's original, and calls it for every request kpa doesn't take. It has
  to be in the page's world: only there can it read the options the page
  passes and give the page the credential it expects. It holds nothing the
  page couldn't: the page's own request, and the answer the page gets.
- **The relay** (`passkey-relay.js`) runs beside it, in the extension's
  isolated world, which the page can't reach. It decides whether a document
  may ask at all, opens a connection to the background for each request and
  holds it until the answer comes, so a page that ends its request ends it
  everywhere (§ 6.6). It holds a waiting request until its tab is in front
  (§ 6.5).
- **The background** (`passkey-background.js`, which shares its scope with
  `background.js`: [`browser.md`](./browser.md) § 6.4) takes one more thing
  from a page's content scripts, beside the badge's `refresh-badge`: a relay's
  passkey request, and only while passkeys are on. It reads the origin from
  the browser's own record of who sent it (§ 6.4). Listing logins, searching,
  filling and unlocking stay the popup's, so a page can't reach them.
- **One request per tab at a time.** Each request starts the host and asks
  kpa, and a page can call `navigator.credentials.get` as fast as it
  likes. The background has one passkey request of a tab at kpa at a time.
  It starts the next no sooner than 500 ms after the one before it
  started, holding it until then: the bound it keeps for the badge
  ([`browser.md`](./browser.md) § 5.8). A request that comes while another
  of its tab is at kpa or held is answered at once, and the page script
  hands it to the browser.

The page can see and send the DOM events between the page script and the
relay. That gives it nothing it couldn't have by calling
`navigator.credentials.get` itself: the origin is never taken from that
path, and no account name crosses it.

### 6.3 Which calls kpa takes

- A `get` with `publicKey` from the site's button (`mediation` absent,
  `optional` or `required`) is asked of kpa. If kpa doesn't answer with an
  assertion or a refusal (§ 6.6), the page script calls the browser's own
  `get` with the same options.
- A conditional `get` (`mediation: "conditional"`), which waits, is the
  browser's own, so the browser's own suggestions stay, and kpa is offered it
  as a waiting request (§ 6.5).
- A `get` with `mediation: "silent"`, without `publicKey` (passwords,
  federated sign-in), or with an extension input kpa has no output for
  (`prf`, `largeBlob` and the like), is the browser's own.
- `navigator.credentials.create` and `store`, and every call of
  `PublicKeyCredential`, aren't replaced.

The relay takes no request from a document the browser's own `get` would
refuse: one that isn't a secure context, one whose origin is opaque (a
sandboxed document's), one with a window of another origin anywhere above it,
and one whose permissions policy turns passkeys off. The page script hands
that request to the browser at once. A page that isn't a secure context has
no `navigator.credentials`, and the script replaces nothing there.
[`browser.md`](./browser.md) § 6.5 has the table, the options kpa won't take
and the credential the page gets.

When the page script calls the browser's own `get` after kpa had the
request, and the page had the focus when it asked, it first waits for the
focus to come back, for five seconds at most: Firefox refuses a WebAuthn call
from a page without it, and kpa's prompt has just had it.

### 6.4 The origin

- **From the browser.** The background takes the frame's origin from the
  URL the browser gives for the sender of a relay's request, and the
  top-level origin from the tab's URL. A page can write neither. When the
  two differ the background answers `site_mismatch` itself, as kpa would,
  and otherwise it sends kpa the frame's origin as both `origin` and
  `top_origin`.
- **What kpa serves.** An `https` origin, or an `http` one whose host is
  `localhost` or a name under it, which browsers treat as secure without
  TLS; a frame whose origin is the top-level page's; and a site's id that
  equals the origin's host or is one of its parent domains, on a label
  boundary (`github.com` from `gist.github.com`, never from
  `evilgithub.com`). A host that is an IP address has no site's id.
  Anything else goes back to the browser, which refuses it or applies its
  own rules, such as related origins.
- **No public suffix list.** A browser doesn't let a page use a public
  suffix (`co.uk`) as its site's id, so no passkey a browser made has one.
  An entry planted with such an id holds a key its author made, so a
  signature with it gives nothing away.
- **The client data names the origin** kpa checked (§ 5.4), so a site
  rejects an assertion relayed from a page of another origin.

This check is the passkeys' own. Which logins match a page is
[`browser.md`](./browser.md) § 4's rule, and the two share the reading of
an origin (§ 4.1 there) and nothing else.

### 6.5 A page that waits

A login page can ask for a passkey without the user asking for one: a
conditional `get`, made as the page loads, which waits until a passkey is
picked. Browsers answer it with passkey autofill, their own passkeys
listed under the username field. Neither browser lets an extension add a
line there, and the extension draws nothing in the page.

- **The browser answers it as before.** The page script makes the browser's
  own request at once, as the page asked, so the browser's suggestions and
  every other authenticator work. kpa is offered the request beside it, and
  an assertion from kpa answers the page and ends the browser's.
- **Answered where the config says.** A site has `autofill` on where its
  override sets it, or sets none and its database sets `autofill_passkeys`
  ([`browser.md`](./browser.md) § 8). kpa then handles a waiting request of
  that site as it does one from the site's button (§ 5.2): the password prompt
  for a locked database, the account prompt, the approval its `confirm`
  asks for. For a site without it kpa answers `not_found`, and the request is
  the browser's alone. A database's default is for a user whose database
  holds passkeys they want answered as the login page opens, without a
  table for each site; an override says otherwise for one.
- **Only the databases that have `autofill` on count.** An account of the
  site in another database is no choice for a waiting request. So with
  `confirm = "never"` on the one that counts, the page signs in where the
  site's button would ask which account.
- **One approval rule.** `confirm` covers a waiting request as it does
  every sign-in (§ 5.3), so a site with `autofill` and `confirm = "never"`,
  or `"once"` after its first approval, is signed in to as its login page
  opens, with no prompt.
- **When the tab is in front.** The relay holds a waiting request until
  its page is visible and its window has the focus, so a page that loads
  in a background tab raises no prompt and signs nothing, and asks when the
  tab is brought to the front.
- **Once per document.** A document is answered one waiting request, and
  the turn is used when kpa answers it: whatever the answer, kpa isn't
  asked again until the page is loaded again, so a `Deny` isn't asked
  twice. A request that ends before kpa answers leaves the turn to the
  next, and so does a reply that says kpa wasn't asked or couldn't be reached
  (`busy`, `unsupported_page`, `host_unavailable`, `daemon_unreachable`). That
  matters in Firefox, which aborts a first conditional request when a second one
  starts: the page's live request is the one answered. Each frame has its own
  relay and its own turn.
- **A page sees a sign-in or nothing.** kpa's assertion answers the page's
  request. Anything else from kpa (a `Deny`, a prompt nobody answered, no
  passkey, a dismissed password prompt) leaves the page waiting on the
  browser's, as if kpa weren't there. So the prompts of a waiting request
  have no `Use another authenticator`.
- **The site's button takes over.** When the page asks the button's way
  while its waiting request is at kpa, the relay ends the waiting one
  first, and its prompt with it (§ 6.6).
- **A convenience, not a boundary** (G-16.6 has the full statement). The hold
  and the turn keep a page the user isn't looking at from raising a prompt, and
  a `Deny` from being asked again, and bind only a request that says it waits.
  A page's own script can ask the button's way at any time, so `autofill` gives
  a page nothing its site's own scripts could not ask for (§ 10).

**Not through the popup.** The popup could list a waiting page's passkeys
beside its logins, for the user to pick one. That is a second place to
choose an account, which the pick wouldn't approve, so kpa's prompt would
follow it; and it gives the extension the site's account names and a
request to list them. A page's waiting request is answered by the prompt
or not at all, and the extension asks kpa for nothing but a sign-in.

### 6.6 Cancelling, timeouts and errors

- **The page ends the request** (its `AbortSignal`, a navigation, a closed
  tab): the relay's connection to the background closes, and the
  background closes the request's native messaging connection. The host,
  which watches its stdin while it waits for kpa's answer, closes its
  connection to the browser socket; and kpa, which watches the connection
  of a request that has a prompt up (`transport::Departure`), ends the
  prompt. A prompt never outlives its page. A request that asks nothing has
  no prompt to end, and kpa watches no connection for it.
- **The page's `timeout`**, for a request from the site's button, is the
  extension's too: when it runs out, the extension ends the request the same
  way. kpa's own prompt timeouts apply inside it. A page that waits has none,
  since neither browser uses a conditional request's `timeout`.
- **Answers, for a request from the site's button.** An assertion resolves
  the page's `get`. `refused` (a deny, a prompt that timed out or couldn't
  run, an unlock that didn't happen, a lock first) reaches the page as
  `NotAllowedError`, the error WebAuthn gives when the user declines. An
  abort is `AbortError`. Every other answer, from kpa, the host or the
  extension, hands the request to the browser's own `get`: kpa had no
  passkey for the site, couldn't serve this request, couldn't be reached,
  speaks another version of the protocol, the user chose `Use another
  authenticator` or dismissed the password prompt that was the first question,
  or the tab was over its bound (§ 6.2).
- **For a page that waits**, an assertion resolves the page's `get`, and
  no other answer reaches the page (§ 6.5).

### 6.7 kpa's side of the wire

The browser socket's passkey request is `passkey_sign_in`, behind its gate
([`browser.md`](./browser.md) § 7.4 has its fields, answers and error codes,
§ 7.5 the steps). `waiting` is its field for a page that waits. The browser
protocol is at version 3: an extension and a kpa of different versions answer
each other `version_mismatch`, the popup says which side to update, as it does
for logins, and the page script leaves every passkey request to the browser.
The socket exists when a database serves logins or passkeys. `unlock` is the
popup's, for a database that serves logins, and a sign-in unlocks the
database it needs itself (§ 5.2).

## 7. Configuration and commands

[`browser.md`](./browser.md) § 8 lists the settings, and
[`config.example.toml`](../config.example.toml) documents each key. What
they are for:

- `serve_passkeys` on a database says it opts in, so nothing in a database
  serves a passkey on its own. `serve_passkeys` and `serve_logins` are
  apart: a database can serve either, both or neither.
- `[passkeys].confirm_prompt` is the prompt program, and
  `confirm_prompt_timeout` how long it may stay open
  (`password_prompt_timeout` where it isn't set).
- A `[[database.passkey]]` is a site's override within one database:
  `relying_party` names the site, `confirm` says when a sign-in asks (§ 5.3)
  and `autofill` whether a page of the site that waits is answered (§ 6.5).
  It is matched exactly and within its database only, so one that isn't a
  host name in lower case, which could never match, is a config error.
- `autofill_passkeys` on a database is the default for `autofill` in it, and
  needs `serve_passkeys`.

`confirm` and `autofill` are two keys because the first is the one approval
rule however the page asks, and the second says whether a waiting page is
answered at all. Silent denial is `autofill = false`, a prompt is `autofill`
with `"always"`, and a silent sign-in is `autofill` with `"never"`.

An override that matches no passkey in its database is a warning in the
log at each unlock, not an error: the database may not have been unlocked on
this machine yet. Overrides under a database without `serve_passkeys = true`
are a config error. The settings are resolved in one place,
`DatabaseConfig::passkey_settings`, which the sign-in and `kpa passkeys` both
ask.

```toml
[passkeys]
confirm_prompt = ["sh", "-c", "exec fuzzel --dmenu --prompt \"$KPA_PROMPT_MESSAGE\""]

[[database]]
name = "personal"
path = "~/databases/personal.kdbx"
serve_passkeys = true

  # A self-hosted service signed in to many times a day: opening its login
  # page signs in, after one approval per unlock.
  [[database.passkey]]
  relying_party = "git.example.org"
  confirm = "once"
  autofill = true

  # Asked on every sign-in, as soon as the login page is open.
  [[database.passkey]]
  relying_party = "github.com"
  autofill = true

[[database]]
name = "work"
path = "~/databases/work.kdbx"
# No `serve_passkeys`: this database's passkeys are never served.

[[database]]
name = "archive"
path = "~/databases/archive.kdbx"
serve_passkeys = true
autofill_passkeys = true    # a login page of any site it holds a passkey for is answered
```

**`kpa passkeys`** (alias `kpa pk`) lists the passkeys kpa finds, and signs
nothing:

```
$ kpa passkeys
SITE             ACCOUNT   DATABASE
github.com       alice     personal
github.com       alice-ci  personal
git.example.org  alice     personal
gitlab.com       carol     work

Skipped:
DATABASE  ENTRY      REASON
personal  Old forum  an algorithm kpa doesn't sign with

Not served, without serve_passkeys: work

Locked, not scanned: archive (3 passkeys at its last unlock) (`kpa unlock <database>` first)
```

- **One line per passkey** of the unlocked databases: the site, the account
  name (§ 4.1) and the database, in config order, then entry order.
  `--full` adds the entry's title, the algorithm and the `confirm` and
  `autofill` in force.
- **Skipped entries**, each with its database, title and reason (§ 4.1).
- **Databases that haven't opted in** are read too, their passkeys listed
  like the others and the databases named, which shows what opting in
  would serve.
- **Locked databases** are named, with the number of passkeys their cache
  of hashes holds (§ 4.3) where kpa has one: all kpa knows of a database
  until it unlocks. The count sits in the sentence that names the locked
  databases, as `list` and `ssh keys` name theirs.
- **Options**: `--database <name>` keeps to one database. `--toml` prints
  instead a `[[database.passkey]]` block per site, grouped under its
  database, with the `confirm` and `autofill` in force, to paste into the
  config and edit. `--json` prints the daemon's answer.

It sends one request, `passkeys` ([`protocol.md`](./protocol.md)), which
reads like `ssh_keys` but isn't activity: a listing doesn't keep a
database unlocked. It returns titles to the caller and keeps them out of the
log, leaves out a title or a site's id the user marked protected, and never
returns a credential id, a user handle or a key.

## 8. Setting up

Nothing is installed for passkeys beyond the extension and its host
([`browser.md`](./browser.md) § 9), and nothing from the system: no group,
rule or kernel module. Two steps:

1. A database opts in with `serve_passkeys = true`, and
   `[passkeys].confirm_prompt` names the prompt program (§ 7).
2. In each browser profile, the extension's settings page has `Sign in
   with passkeys from kpa`. Turning it on makes the browser ask to allow
   the extension on every site, unless the badge has that access already
   (§ 6.1).

The pages loaded from then on send kpa their passkey requests.

**Day to day**

| Action | What happens |
| --- | --- |
| "Sign in with a passkey" on a site, database unlocked | kpa asks `Approve sign-in to github.com as "alice"?`. Allow signs in. No browser dialog opens |
| The same, database locked | kpa asks `Unlock database personal to sign in to github.com?`, then for the approval. Dismissing the password prompt opens the browser's own dialog |
| A site with two accounts | kpa asks `Sign in to github.com with which account?` and lists them |
| A site with `confirm = "once"`, used earlier in this unlock | The sign-in goes through with no prompt |
| Opening the login page of a site with `autofill` on | kpa asks as it does for the site's button, once the tab is in front. `Deny` leaves the page as it was, for a password or the browser's own passkeys |
| The same, with `confirm = "never"`, or `"once"` used earlier in this unlock | The page signs in as it opens |
| Opening the login page of any other site | Nothing from kpa until the site's passkey button is used |
| Opening the extension's popup | It lists the site's logins, as without passkeys |
| A site whose passkey is on a hardware key or a phone | kpa has none for it, and the browser's own dialog opens |
| A site with one in kpa and one on a hardware key | Pick `Use another authenticator` to reach the hardware key |
| Registering a passkey | The browser's own dialog opens, as without kpa. To have kpa serve it, create it in a KeePass client: on a phone, or in a browser profile with the client's own extension instead of kpa's |
| Closing the tab while kpa's prompt is up | The prompt goes |
| Turning passkeys off in the settings | Every passkey request is the browser's, and logins fill as before. The access goes back to the browser unless the badge is on |
| Screen locks | kpa has locked everything, and leaves requests to the browser until it unlocks |

## 9. Registration

kpa never creates a passkey. Registering one means storing a new private
key, and kpa writes no database: read-only is what makes it safe to run
next to a KeePass client that has the same file open
([`design.md`](./design.md) § Scope, G-1). So `serve_passkeys` adds no write
path, the extension doesn't replace `navigator.credentials.create`, and no
type or setting exists for registration. A site's registration reaches the
browser as if kpa weren't installed.

What registration would take, and why each part is out of reach of this
design: `keepass` built with its save feature, which the read-only
guarantee rests on leaving out; a way to save without losing what another
client wrote to the same file meanwhile; and a threat model in which a
request from the browser can change the database. `TODO.md` lists it as an
idea.

## 10. Claims

What passkey sign-in claims and what it accepts is
[`threat-model.md`](./threat-model.md)'s, and [`browser.md`](./browser.md)
§ 10 has the extension's own claims, which these extend. The passkey
claims are G-3.8 (only an assertion leaves, never the key), G-17 (a passkey
signs for the origin the browser reported, from an unlocked database that
opts in, under the approval its site's `confirm` asks for), G-12.7 (no prompt
where nobody can see it), G-5.10 (a sign-in's prompts end with its
requester) and G-16.5 to G-16.7 (what a page gets back, the hold and turn
of a request that waits, the background's bound), with T-29 for the wrong
site or a missing approval, T-23, T-26 and T-28 for what a page can ask of
kpa and how fast, and NG-10 for what the user's own `confirm` and `autofill`
allow. A passkey's site id and account name are A-3, and the cache
of hashes is G-4.2's and T-5's.

## 11. Code

A subsystem, a front end's module and the extension's scripts, with small
additions to the others. [`module-structure.md`](./module-structure.md) has
every subsystem and what it uses.

```
crates/kpa/src/
  passkeys/                   what `control` and `browser` share about passkeys
    mod.rs                    Passkey and the subsystem's exports
    find.rs                   scan, answering: finding passkeys in an open database; the one
                              place that reveals a private key's text
    reason.rs                 SkipReason: why an entry that holds a passkey isn't served
    decode.rs                 base64 and base64url, as clients write them
    key.rs                    the private key: PKCS#8 in, Algorithm, a signing key
    assertion.rs              Assertion::sign: authenticator data and signature
    cache.rs                  HashCache: the cache of hashes, in the directory it is given, and its observer
    site.rs                   serves: the page's origin against the site's id
    candidates.rs             asks_about, candidates: which databases are asked and which of
                              their passkeys can answer, a credential id once, at most 20
    locked.rs                 locked_on_offer: which locked databases to offer, from the cache
                              of hashes and what the caller says of each
    testing.rs                throwaway keys and entries (tests only)
  host_name.rs                a host name in the form a browser gives one
  cache_file.rs               the atomic, mode 0600 write both caches use
  config.rs                   serve_passkeys, autofill_passkeys, PasskeysConfig,
                              PasskeyConfig, DatabaseConfig::passkey_settings, validation
  web_origin.rs               Origin: the page origin as kpa reads it
  databases/mod.rs            fields::PASSKEY_* names; the private key is DeriveOnly
  frontends/browser/
    mod.rs                    Api, the gate, one arm per op (`PasskeySignIn`)
    proto.rs                  SignInRequest, SignedIn, the errors, the protocol's version
    unlock.rs                 the unlock on screen a sign-in shares with the popup
    host.rs                   kpa-browser-host's relay; it watches stdin while it waits
    passkeys/
      mod.rs                  the module's doc and its files
      client_data.rs          the client data kpa writes and signs
      candidates.rs           each database's candidates, and what decides whether each asks
      locked.rs               which locked databases to offer, with what the Api knows of them
      grants.rs               PasskeyGrants: the "once" grants, ended by a lock
      overrides.rs            warn_unmatched: the warning for an override that matches no passkey
      prompts.rs              the questions, what each line means, and whether anything is asked
      sign_in.rs              the flow, and the log lines
      testing.rs              fixtures (tests only)
  frontends/control/
    passkeys.rs               the `passkeys` op: scan the unlocked databases
    proto/passkeys.rs         its request and report
    client/passkeys_report.rs the text and the --toml blocks `kpa passkeys` prints
  prompt/                     ChoiceProgram, Choice with lines to pick among, distinct lines
  cancel.rs                   CancelToken::any: a prompt ends with any of several
  transport/departure/        Departure: a token cancelled when the requester leaves
  daemon/mod.rs               wires HashCache (with warn_unmatched) and PasskeyGrants as observers, and the prompt
  main.rs                     the `passkeys` subcommand (alias `pk`)
extension/
  passkey-page.js             the page script, in the page's world
  passkey-relay.js            the relay, in the extension's world
  passkey-background.js       registering the scripts; a relay's requests
  background.js               shares its scope: askKpa, originOf, featureIsOn; loads the file above
  options.html, options.js    the two switches and their stored settings
  manifest*.json              the optional host permissions; the background's scripts
```

- **`passkeys`** reads databases only through a guard a front end hands it
  (`databases` is the only subsystem it uses besides `config`, `host_name`
  and `paths`) and hears of an unlock as an observer. It is pure but for the
  cache file. It decides the parts of a sign-in that aren't a front end's: the
  origin against the site's id (`serves`, over `web_origin`'s `Origin`), which
  databases are asked, the candidates of an open database it is handed, and
  which locked databases to offer, from the cache of hashes and what the caller
  says of each (`LockedDatabase`). It takes a site's id, a hash and an allow
  list and returns an assertion, and knows nothing of browsers, so a front end
  for an OS credential service sits over it without changing it.
- **`frontends::browser::passkeys`** owns the sign-in: besides the rest of
  `frontends::browser` it uses `authn`, `cancel`, `config`, `databases`,
  `log`, `output`, `passkeys` and `prompt`, and nothing of another front end.
  The gate (`authz`, `display_session`) is read by the front end before it.
- **`control`** has the `passkeys` request and its report, and reads the
  cache for the count of a locked database.
- **Portability.** Nothing here is OS-specific: the extension and its host
  carry over to macOS, so Chromium and Firefox there serve passkeys with the
  same code, with the cache of hashes under `~/Library/Caches/kpa/passkeys/`
  (`paths`). With `device_check = true` the approval is a Touch ID sheet
  where the check can be made, whose `Use another authenticator` button hands
  the request to the browser as the line of that name does. A requester leaving goes through
  `transport`'s seam
  ([`portability.md`](./portability.md)).
- **Dependencies.** No crate of its own. `p256`, `ed25519-dalek` and `rsa` are
  in the tree through `ssh-key`; kpa names them directly, at the same
  versions, for their PKCS#8 parsing and their signatures, with
  `ed25519-dalek`'s `zeroize` so a dropped key is wiped. `rsa` 0.10 is
  constant-time (T-22). The passkey scripts add no library to the extension.

**Tests**

- **Unit tests** sit beside the code: `crates/kpa-core/src/passkeys/` (entries as each client
  writes them, every skip reason, assertions checked against the public key,
  the cache, with the fixed keys of `crates/kpa-core/src/passkeys/testing.rs`),
  `crates/kpa/src/frontends/browser/passkeys/` (the origin rules, the client data's bytes,
  candidates, the prompts and their lines, the flow),
  `crates/kpa/src/frontends/control/passkeys.rs` and `client/passkeys_report.rs`, and
  `crates/kpa/src/config.rs` for the settings and their errors.
- **`crates/kpa/tests/browser.rs`** drives `passkey_sign_in` through the browser socket in
  process, with scripted prompts, against a real `Databases`: each step of
  [`browser.md`](./browser.md) § 7.5, each `confirm`, a page that waits, unlock
  on demand, and the races (a lock while a prompt is up or before the
  signature, a requester that leaves). `crates/kpa/tests/common/passkeys.rs` has its
  throwaway passkeys, its prompt programs and `Answer::verifies`, the check of
  a signature against the public key; `assert_signed` in the test file checks
  the rest of an assertion as a site would (the hash of the site's id, the
  flags, the counter). `crates/kpa/tests/fixture.sh` makes the keys and
  `fixture-passkeys.kdbx`, which `crates/kpa/tests/browser.rs`, `crates/kpa/tests/log.rs` and
  `crates/kpa/tests/control.rs` use.
- **`crates/kpa/tests/log.rs`** pins the sign-in's log lines and that `kpa passkeys` leaves
  database content out of the log. **`crates/kpa/tests/control.rs`** covers `kpa passkeys`
  (what it lists, the count of a locked database, `--json`), `list` and
  `copy` leaving the private key out, and `kpa serve` with only passkeys.
  **`crates/kpa/tests/browser_host.rs`** covers the host closing its connection when
  stdin closes while kpa takes its time, and **`crates/kpa/tests/departure.rs`** a requester
  that can't be watched.
- **Fuzzing**: `fuzz/fuzz_targets/passkey_entry.rs` reads passkey attributes
  and keys, `browser_request.rs` the socket's decoder, and
  `browser_host_frames.rs` the host's relay.
- **The extension's Node tests** (`node --test "extension/test/*.test.js"`):
  `passkey-page.test.js`, `passkey-relay.test.js`, `passkey-background.test.js`
  and `passkey-flow.test.js` (the three together, with a browser that aborts the
  first of two conditional requests and one that refuses the second),
  `options.test.js` (the switches and the access) and `manifest.test.js`.
- **In real browsers**: `extension-find` (`nix/extension-find-check.nix`,
  `extension/test/find/`, `passkey-pages.js`) for what a page receives, the
  page script before the page's own, and the opt-in from the settings page;
  `browser-e2e` (`nix/browser-e2e-check.nix`, `nix/browser-e2e/databases.py`,
  `extension/test/e2e/passkeys.js`) for sign-ins against a real `kpa serve` in
  Chromium and Firefox, the server verifying each assertion.

[`browser.md`](./browser.md) § 11 describes each kind of test in full.

## Sources

- [Web Authentication, Level 3](https://www.w3.org/TR/webauthn-3/)
- [`optional_host_permissions` (MDN)](https://developer.mozilla.org/en-US/docs/Mozilla/Add-ons/WebExtensions/manifest.json/optional_host_permissions)
- [`scripting.registerContentScripts()` (MDN)](https://developer.mozilla.org/en-US/docs/Mozilla/Add-ons/WebExtensions/API/scripting/registerContentScripts)
