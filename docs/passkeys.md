# kpa — passkeys

kpa signs in to websites with the passkeys stored in its databases, through
its browser extension ([`browser.md`](./browser.md)), once the user turns
passkeys on in its settings. The extension's page script takes a page's
passkey requests, hands those kpa can answer to `kpa serve` over the
browser socket, and gives every other one back to the browser untouched. A
KeePass client creates the passkeys and kpa uses them, as it does TOTP
seeds and SSH keys.

**Not built yet.** This doc is the design the implementation follows.
Nothing in `src/` or `extension/` implements it, and the other docs don't
describe it. The steps are in [`TODO.md`](../TODO.md). It adds to the
extension, its native messaging host and the browser socket, which fill
logins without it.

It follows the rules the SSH agent set ([`ssh-agent.md`](./ssh-agent.md)): a
database opts in, private keys never leave kpa, a use is approved on screen,
a locked database is unlocked on demand, and a lock ends everything. Prompt
timeouts and the screen-lock rules are [`headless.md`](./headless.md) § 6.

## 1. Overview

- **Turned on in the extension's settings.** Passkeys need a script of the
  extension's in every page, there before the page's own, which logins
  don't. A switch on the settings page turns them on and asks the browser
  for access to every site, the access the badge uses
  ([`browser.md`](./browser.md) § 5.8). With the switch off, nothing of
  this doc runs in a page (§ 6.1).
- **The page script takes the request.** It replaces the page's call for a
  passkey. A request for a site kpa has a passkey for goes to `kpa serve`;
  any other goes to the browser's own implementation, so hardware keys,
  phones and the browser's own passkeys work as they did.
- **Sign-in only.** kpa answers `get`, a signature over the site's
  challenge. It never registers a passkey: that would write the database,
  and kpa is read-only (§ 9). The extension leaves registration to the
  browser.
- **A page that waits for a passkey is answered where the config says.**
  A login page can ask for a passkey as it loads and wait. kpa answers it
  only for a site whose `autofill` is on, with the prompt it shows for the
  site's button (§ 6.5). The popup stays about logins, and the extension
  draws nothing in the page.
- **Databases opt in, and kpa finds the passkeys.** A database with
  `serve_passkeys = true` has every passkey among its entries served: the
  `KPEX_PASSKEY_*` attributes KeePass clients store one under (§ 4).
- **Every sign-in is approved on screen**, by kpa's own prompt program, in
  a prompt that names the site and the account and doubles as the account
  picker when a site has several. A per-site setting can ask once per
  unlock instead, or never (§ 5.3).
- **A locked database is unlocked on demand.** kpa caches a hash of each
  passkey's site and credential id, and nothing else, so it knows which
  locked databases to offer, beside the accounts of the unlocked ones. The
  unlock prompt names the site.
- **No prompt where nobody can see it.** The browser socket answers only a
  browser on the desktop while the screen is unlocked. Anything else gets
  nothing from kpa, and the browser carries on as if kpa weren't there.
- **kpa checks the origin.** The extension takes the page's origin from the
  browser, never from the page. kpa checks the site's id against it and
  writes the client data it signs (§ 6.4).
- **`kpa passkeys` lists them**: each passkey kpa finds, by site, account
  and database, the entries it skips and why, and the databases still
  locked (§ 7).
- **Private keys never leave kpa.** Only signatures do. `copy` refuses the
  attribute that holds one and `list` doesn't name it.
- **ES256, EdDSA and RS256**, through the RustCrypto crates the SSH agent
  already brings in. kpa implements no cryptography.

## 2. Use cases

**Served**, in a browser that has the extension with passkeys turned on:

- The site's "sign in with a passkey" button, with or without a username
  typed first, as the only factor or as a second one.
- Passkey autofill: a page that waits for a passkey, for the sites the
  config turns it on for (§ 6.5).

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
- **A request from a frame** of another origin than the page's, and a site
  id that isn't the page's host or one of its parent domains (WebAuthn's
  related origins) (§ 6.4).
- **Browsers the extension doesn't serve**: a browser without it or with
  passkeys off, a Flatpak or Snap browser ([`browser.md`](./browser.md)
  § 9.5), an application that embeds a browser engine. And other programs
  that use passkeys, such as `libfido2`'s tools.
- **Passkeys kpa can't read**: an algorithm outside the three above, or a
  key that doesn't parse (§ 4.1). `kpa passkeys` says which and why.

**Machines without kpa** keep their KeePass client's browser integration
over the same synced vault. kpa changes nothing in the file.

## 3. Why the browser extension, and why an opt-in

A password manager reaches a browser at one of three layers:

| Route | How it works | For kpa |
| --- | --- | --- |
| Browser extension and native host | The extension replaces the page's `navigator.credentials` calls and forwards them to a local program | kpa's own, already there for logins. A request kpa doesn't answer goes to the browser |
| OS credential service | The browser asks a system service, which asks a registered provider | Linux's (`credentialsd`, the experimental Credential portal) has no provider interface a password manager can implement, and no browser calls it without an extension |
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
  replaces aren't the browser's own.
- **A page can start a passkey request.** It reaches kpa only for a site
  kpa has a passkey for, and then kpa's prompt, by default. A page still
  can't list or fill logins (§ 6.2).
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
| `KPEX_PASSKEY_FLAG_BE`, `KPEX_PASSKEY_FLAG_BS` | The backup-eligible and backed-up flags: `1` or `true` is set, a missing attribute is set too, and BS is only ever set with BE |

A database opts in with `serve_passkeys = true` (§ 7). When it unlocks, kpa
scans it:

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
5. Skip what can't be served, each with its reason: an attribute that
   doesn't decode, a credential id over 1023 bytes or a user handle over
   64 (WebAuthn's limits), another algorithm, a shorter RSA key, a key too
   large to read, a relying party that isn't a host name in the form a
   browser gives one (lower case, no trailing dot, labels as
   [`browser.md`](./browser.md) § 4.1 reads them), or is an IP address.
   Such a relying party could never equal a page's. Each is logged at
   unlock by its entry's uuid, and listed by `kpa passkeys`.

A credential id found in two opted-in databases is served from the first in
config order of those unlocked, and a locked database isn't offered for a
credential an unlocked one already serves (§ 5.2).

**The account name** kpa shows is the passkey's username, else the entry's
username, else the entry's title: the first of them that has a value the
user didn't mark protected. A passkey with none is shown by its entry's
uuid. It is entry content, escaped and length-capped like the rest (T-13).

**What kpa shows of a passkey** is its site's id and its account name, in
`kpa passkeys` and in the prompts. The site's id shown in a prompt is the
request's, which equals the entry's. `kpa passkeys` leaves
out a site's id the user marked protected, as `list` leaves out a
protected title, and matching reads it all the same.

**Authorization lives in config, not in the vault**, as for SSH keys. A
database's content decides which passkeys exist. Config decides whether the
database is served at all and how each site is approved. No vault content
can exempt a passkey from approval.

### 4.2 The private key stays in

`databases` hands out the attribute that holds a passkey's private key as
a derive-only value, as it does a TOTP seed and an attachment
([`threat-model.md`](./threat-model.md) G-3), in every database, opted in
or not. So `list` leaves it out of an entry's `fields`, a `copy` that
names it answers `field_empty`, and the one reader the build allows is the
code in `passkeys` that parses the key and signs with it.

kpa parses the key for each signature and zeroizes the parsed copy
afterwards. Nothing about a passkey is kept between requests beyond what
the unlocked database already holds, so a lock has no key cache to clear.

### 4.3 The cache of hashes

After each scan, kpa writes `$XDG_CACHE_HOME/kpa/passkeys/<database>`,
where `<database>` is the config name, mode 0600. For each passkey the file
holds two SHA-256 hashes: of the relying party's id, and of the credential
id. No site name, account name or entry title is in it. While a database is
locked, this file is how kpa knows that a request is for one of its
passkeys (§ 5.2).

- A passkey removed from the vault stays in the file until the next unlock
  rewrites it. An unlock picked for it then finds nothing, and the sign-in
  is refused.
- A passkey added to the vault is known from the next unlock on.
- With no cache file yet, as on a fresh machine, a locked database answers
  nothing until its first unlock.
- Tampering with the file needs the user's uid. The most it does is offer
  the database's unlock for a site it has no passkey for.

The hash of a site's id is no secret: it is in every assertion the site
receives. What the file gives its reader is a way to test a guessed site
name against it, and the number of passkeys. The credential id is hashed
because clients store it as a protected value, and equality is all the
lookup needs.

## 5. Signing in

### 5.1 Situations

| # | Situation | Database unlocked | Database locked |
| --- | --- | --- | --- |
| P1 | Sign-in to a site with one passkey | The approval prompt, unless the site's `confirm` says otherwise, then the signature | The unlock prompt naming the site, then as unlocked |
| P2 | Sign-in to a site with several accounts | The account prompt | The unlock prompt, then the account prompt |
| P3 | Sign-in to a site with passkeys in two databases, one of them locked | The account prompt: the unlocked database's accounts, and a line to unlock the other | Picking that line raises the unlock prompt, then as unlocked |
| P4 | Passkey autofill: a page that waits for a passkey | With `autofill` on for the site, as P1 to P3 once the tab is in front. Without it, the browser handles it | With `autofill` on, the unlock prompt, then as unlocked |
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
or waits for one (§ 6.5). kpa works through it in this order:

1. **Who is asking.** The browser socket's gate
   ([`browser.md`](./browser.md) § 5.5): a request from outside the
   desktop, or while the display session isn't active and unlocked, gets
   `no_display`, and the page script hands it to the browser. kpa doesn't
   look at the vault for it.
2. **The origin** is checked against the site's id (§ 6.4). A request that
   fails the check goes back to the browser, which refuses it or serves it
   by its own rules.
3. **Candidates** are the passkeys of unlocked, opted-in databases whose
   relying party equals the request's, byte for byte, and whose credential
   id is on the allow list if there is one. There is no subdomain or suffix
   matching: the site's id is what the passkey was made for. For a request
   from a page that waits (§ 6.5), only the databases whose override for
   the site sets `autofill` count, here and in the next step.
4. **Locked databases on offer** are the locked, opted-in databases whose
   cache has the site's hash and, with an allow list, one of its ids'
   hashes, for a passkey that isn't a candidate already. A database whose
   unlock is already in progress isn't offered.
5. **With neither**, the request goes back to the browser, with no prompt.
6. **Approval** (§ 5.3) picks the one passkey that signs. With one
   candidate and no locked database on offer, it is the approval prompt,
   or nothing, as the site's `confirm` says. With one locked database and
   no candidate, it starts with that database's unlock prompt. Otherwise
   the account prompt lists them all: an account picked is approved, and a
   database picked raises its unlock prompt.
7. **After an unlock**, the request goes on from step 3 with that
   database's passkeys alone. The approval follows, for the account the
   database really holds.
8. **The signature** is made (§ 5.4) if the database is still in the unlock
   the approval was for. A lock in between refuses the request.

A locked database is offered beside the unlocked ones, not only when they
have nothing for the site: the account this sign-in is for may be in
either, and only the user knows which. kpa can't name a locked database's
accounts, so its line names the database. One whose cached passkeys for
the site are all candidates already has nothing to add, and isn't offered.

**Unlock on demand** is the unlock `kpa unlock` runs, with the same
`prompt` in the same queue, and the four steps every front end follows
([`design.md`](./design.md) § Unlocking): take the database's unlock and
its token, check the browser socket's gate, ask, finish. The question says
what for: `Unlock database personal to sign in to github.com?`. Answering
it approves nothing; the approval follows.

### 5.3 Approval

A per-site setting, `confirm`, decides when a sign-in asks:

- `"always"` (default): every sign-in asks.
- `"once"`: the first sign-in with a passkey after each unlock asks. The
  approval holds until the database locks, and is for that passkey, not for
  the site's other accounts.
- `"never"`: a sign-in never asks.

With more than one choice, candidates or locked databases on offer, the
account prompt always appears, whatever their `confirm`: choosing is the
question. So `"once"` and `"never"` change something only where one
passkey can answer and no locked database is on offer.

`confirm` is the one approval rule, for a request from the site's button
and for one from a page that waits (§ 6.5). kpa can't tell a click on the
button from a page that asks as it loads: the page chooses how it asks,
and a rule for each way would let it choose the weaker.

**The prompt.** `passkeys.confirm_prompt` is an argv with the contract of
the SSH agent's `confirm_prompt` ([`ssh-agent.md`](./ssh-agent.md) § 6.7):
kpa writes the choices on stdin, one per line, and reads the chosen line
from stdout. A non-zero exit, or any other output, means deny. The question
is in `KPA_PROMPT_MESSAGE` and its pieces in `KPA_PROMPT_DATA`. One program
can serve both settings. It is required once a database has
`serve_passkeys = true`: without it `kpa serve` refuses to start.

| Request | Message | Choices |
| --- | --- | --- |
| One candidate | `Approve sign-in to github.com as "alice"?` | `Allow`, `Use another authenticator`, `Deny` |
| Several candidates, or locked databases on offer | `Sign in to github.com with which account?` | One line per account, `alice [personal]`, one per locked database, `Unlock work`, then `Use another authenticator` and `Deny` |
| A page that waits | The same two messages | The same lines, without `Use another authenticator` |

An account line is the account name and its database, and a locked
database's line is `Unlock` and its name. The prompt lists at most 20
accounts, the first in config order and then entry order: a longer list
would be no use to choose from, and every line goes to the program before
it answers. Two lines that would be equal are
numbered (`alice [personal] (2)`), so every line is distinct and none can
equal `Deny`. The answer is matched against the lines kpa wrote, never
parsed.

**`Use another authenticator`** hands the request back to the browser, as
if kpa had no passkey for the site: the extension takes every request
before the browser does, so this is how a site that also has the user's
hardware key or phone reaches them. A page that waits isn't offered it: a
`Deny` leaves the page waiting on the browser, which is the same thing
(§ 6.5).

`KPA_PROMPT_DATA` ([`design.md`](./design.md) § Configuration and
logging) has, beside `v`, `site`, the site's id; `accounts`, a list of
`{"name", "database"}` in the order of the lines (one element for an
Allow/Deny prompt); and `unlock`, the names of the locked databases on
offer, in the order of their lines after the accounts'. The unlock prompt
has `database` and `site`, as the browser's own unlock prompt does. Every
string is made display-safe as the other prompts' are, and each has its
own length budget. The site's id is never cut.

**Where prompts may appear.** On screen only, behind the browser socket's
gate: a requester on the desktop while the display session is active and
unlocked ([`browser.md`](./browser.md) § 5.5). The requester is the host
the browser starts, which runs in the browser's cgroup. A request the gate
turns away goes back to the browser (§ 5.2, step 1), and an unlock reads
the gate again once it has its token, the order every unlock keeps. There
is no pending list and no approval from a terminal. A prompt is ended by
its timeout (`prompt_timeout` for the unlock,
`passkeys.confirm_prompt_timeout` for the approval), by a lock of its
database, and by the page or the browser ending the request (§ 6.6).
Unlock and approval prompts share the one prompt queue, with the SSH
agent's, the browser's and `kpa unlock`'s.

### 5.4 The assertion

kpa answers with one assertion, for the passkey the approval picked:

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
clients' extensions report, and no extension outputs.

**What "user verified" rests on.** Sites that accept a passkey as the only
factor require the flag. kpa's basis is the unlocked database: the user
gave its master password for this unlock, and the database has been under
kpa's lock policy since. kpa doesn't verify the user again for each
sign-in, and with `"once"` or `"never"` it sets both flags without asking
anything. KeePass clients set them the same way.

### 5.5 Lock, idle and the log

- **Lock** drops the database's `"once"` approvals, kills a prompt on
  screen for it, and refuses a sign-in whose database locked after it was
  approved.
- **Freshness.** The freshness guard runs before each read of a database,
  as it does for `copy` (G-8).
- **Idle.** A sign-in the user approved on screen resets its database's
  idle timer. One that asked nothing (`"once"` already approved, `"never"`)
  doesn't, and neither does a refusal: nothing that can reach the socket
  keeps a database unlocked without a person answering.
- **The log** has one line per sign-in and per sign-in refused after a
  prompt: the site's id, the database, the outcome, and whether it asked.
  Never the account name, the entry's title or the credential id. A
  request kpa hands back to the browser is logged at `debug` only, and
  without its site: with passkeys on, the extension sends kpa every site's
  passkey requests, and the log is no record of them.

## 6. In the browser extension

### 6.1 Turning passkeys on

- **The switch.** The extension's settings page
  ([`browser.md`](./browser.md) § 5.8) has a second switch, `Sign in with
  passkeys from kpa`, with a note on what it allows. It is off by default.
- **The access is the badge's.** Passkeys need the extension's optional
  host permissions, `http://*/*` and `https://*/*`, which the manifest
  declares for the badge. Turning either switch on asks the browser for
  them if they aren't held, in the click's own turn, and the browser shows
  its own prompt. Turning one off gives them back only if the other is off
  too.
- **Two settings.** One grant can't say which of the two the user turned
  on, so each switch is a setting in the extension's local storage, `badge`
  and `passkeys`. A feature runs while its setting is on and the access is
  held, and its switch shows exactly that. Taking the access back in the
  browser's own settings stops both, and granting it there starts
  whichever is set. A click stores both settings as the page shows them,
  before it asks for the access, so the background, which hears of the
  access from the browser, starts only what the user turned on; a request
  the user declines puts them back. With no `badge` setting stored, held
  access means the badge, so an install that holds the access and has had
  no click on either switch shows its badge and no passkeys.
- **The scripts.** While passkeys are on, the background keeps the page
  script and its relay (§ 6.2) registered for every `https` page, and for
  the `http` pages of `localhost` and the names under it, in every frame,
  at `document_start`. It brings the registration in line when a setting
  or the access changes and when the extension starts, is installed or is
  updated, as it does the badge's content script. Turning passkeys off
  unregisters them and tells the relays in open pages to stop: from then
  on their pages' requests are the browser's. A page that was open when
  passkeys were turned on gets the scripts at its next load, since the
  page script has to be there before the page's own.
- **Narrowed access.** Chromium lets the user keep an extension to some
  sites, or to a click on its button. The scripts then run only where the
  browser lets them, and the other sites' passkey requests stay the
  browser's.

The manifest doesn't change: the optional host permissions are the badge's
and `storage` is there for the pick that carries over
([`browser.md`](./browser.md) § 6.2), so an update that brings passkeys
asks the user for nothing. The popup, the find and fill scripts and the
badge's content script don't change either: the popup lists logins, and no
passkey.

### 6.2 What runs where

```
page ──── navigator.credentials.get ────▶ page script   (the page's world)
                                              │ DOM events
                                           relay         (the extension's world)
                                              │ extension messages
                                           background
                                              │ native messaging
                                           kpa-browser-host
                                              │ $XDG_RUNTIME_DIR/kpa/browser
                                           kpa serve: frontends::browser
```

- **The page script** runs in the page's own JavaScript world, before any
  of the page's scripts (a content script in the main world, at
  `document_start`). It replaces the call of § 6.3, keeps the browser's
  original, and calls it for every request kpa doesn't take. It holds
  nothing the page couldn't: the page's own request, and the answer the
  page gets.
- **The relay** runs beside it, in the extension's isolated world. For
  each request it opens a connection to the background and holds it until
  the answer comes, so a page that ends its request ends it everywhere
  (§ 6.6). It holds a waiting request until its tab is in front (§ 6.5).
- **The background** ([`browser.md`](./browser.md) § 6.1) takes one more
  thing from a page's content scripts, beside the badge's `refresh-badge`:
  a relay's passkey request, and only while passkeys are on. It reads the
  origin from the browser's own record of who sent it (§ 6.4). Listing
  logins, searching, filling and unlocking stay the popup's, so a page
  can't reach them.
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

| Call | What the page script does |
| --- | --- |
| `navigator.credentials.get` with `publicKey`, from the site's button (`mediation` absent, `optional` or `required`) | Asks kpa (§ 5.2). If kpa doesn't answer with an assertion or a refusal (§ 6.6), calls the browser's own `get` with the same options |
| The same with `mediation: "conditional"`: a page that waits | Calls the browser's own, so the browser's own suggestions stay, and hands kpa the request as a waiting one (§ 6.5). An assertion from kpa answers the page and ends the browser's; anything else leaves the browser's pending |
| `get` with `mediation: "silent"`, or without `publicKey` (passwords, federated sign-in) | The browser's own |
| `navigator.credentials.create` and `store`, and every call of `PublicKeyCredential` | Not replaced: the browser's own |

The page script hands the browser, without asking kpa, every request from a
page that isn't a secure context and every request from a frame whose
origin isn't the top-level page's.

When the page script calls the browser's own `get` after kpa had the
request, it first waits for the page to have the focus again: Firefox
refuses a WebAuthn call from a page without it, and kpa's prompt has just
had it.

### 6.4 The origin

- **From the browser.** The background takes the frame's origin from the
  URL the browser gives for the sender of a relay's request, and the
  top-level origin from the tab's URL. A page can write neither. It sends
  both to kpa.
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

- **Answered where the config says.** A site's override sets `autofill`
  (§ 7). kpa then handles a waiting request of that site as it does one
  from the site's button (§ 5.2): the unlock prompt for a locked database,
  the account prompt, the approval its `confirm` asks for. For a site
  without the setting it answers `not_found`, and the request is the
  browser's alone.
- **One approval rule.** `confirm` covers a waiting request as it does
  every sign-in (§ 5.3). So a site with `autofill` and `confirm = "never"`,
  or `"once"` after its first approval, is signed in to as its login page
  opens, with no prompt.
- **When the tab is in front.** The relay holds a waiting request until
  its page is visible and its window has the focus, so a page that loads
  in a background tab raises no prompt and signs nothing.
- **Once per page load.** The first waiting request of a document goes to
  kpa. Those the page makes after it are the browser's alone, so a `Deny`
  isn't asked again until the page is loaded again.
- **A page sees a sign-in or nothing.** kpa's assertion answers the page's
  request and ends the browser's own. Anything else from kpa (a `Deny`, a
  prompt nobody answered, no passkey) leaves the page waiting on the
  browser's, as if kpa weren't there. So the prompts of a waiting request
  have no `Use another authenticator`.
- **The site's button takes over.** When the page asks the button's way
  while its waiting request is at kpa, the relay ends the waiting one
  first, and its prompt with it (§ 6.6).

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
  of a request that has a prompt up, ends the prompt. A prompt never
  outlives its page.
- **The page's `timeout`** is the extension's too: when it runs out, the
  extension ends the request the same way. kpa's own prompt timeouts apply
  inside it.
- **Answers, for a request from the site's button.** An assertion resolves
  the page's `get`. `refused` (a deny, a prompt that timed out or couldn't
  run, a lock first) reaches the page as `NotAllowedError`, the error
  WebAuthn gives when the user declines. An abort is `AbortError`. Every
  other answer, from kpa, the host or the extension, hands the request to
  the browser's own `get`: kpa had no passkey for the site, couldn't serve
  this request, couldn't be reached, speaks another version of the
  protocol, or the tab was over its bound (§ 6.2).
- **For a page that waits**, an assertion resolves the page's `get`, and
  no other answer reaches the page (§ 6.5).

### 6.7 kpa's side

Passkeys add one request to the browser socket
([`browser.md`](./browser.md) § 7.4), behind its gate:

| Request | Carries | Answer |
| --- | --- | --- |
| `passkey_sign_in` | `origin`, `top_origin`, `site`, `allow`, `challenge`, and `waiting`, false unless given | `credential_id`, `client_data`, `authenticator_data`, `signature`, `user_handle` |

- **The fields.** `origin` is the frame's and `top_origin` the tab's.
  `site` is the relying party's id the page named, as it named it, and the
  origin's host when it named none. kpa compares it byte for byte, so the
  extension never rewrites it. `allow` is the allow list, empty when the site sent
  none. `waiting` says the page waits for a passkey and didn't ask for one
  now (§ 6.5). The allow list, the challenge and the answer's five fields
  are base64url. A request is one line under the socket's cap of 64 KiB,
  which bounds the allow list: a longer one is `malformed_request`, and
  the browser serves it.
- **The socket** exists when a database serves logins or passkeys.
- **`unlock`** doesn't change. It is the popup's, for a database that
  serves logins ([`browser.md`](./browser.md) § 5.6). A sign-in unlocks the
  database it needs itself (§ 5.2).

Errors use the browser socket's codes ([`browser.md`](./browser.md)
§ 7.4): the gate's, the decoder's and the version's, the host's and the
extension's. `not_found` is kpa having no passkey, and no locked database
on offer, for the site, or none whose `autofill` is on for a waiting
request. And three of their own:

- `site_mismatch`: the site's id isn't the origin's host or one of its
  parent domains, the origin is `http` on a host other than `localhost` or
  a name under it, its host is an IP address, or the frame isn't of the
  top-level page's origin. An origin that isn't `http` or `https` at all
  is `malformed_request`, as for every request;
- `another_authenticator`: the user picked `Use another authenticator`;
- `refused`: kpa won't sign (§ 6.6).

**The version.** The request makes the browser protocol version 3
([`browser.md`](./browser.md) § 7.4). An extension and a kpa of different
versions answer each other `version_mismatch`: the popup says which side to
update, as it does for logins, and the page script leaves every passkey
request to the browser.

### 6.8 Browser versions

The extension's own, Chromium 121 and Firefox 140
([`browser.md`](./browser.md) § 6.3), cover what passkeys use: content
scripts registered at run time in the page's own world (Chromium 102,
Firefox 128), host permissions asked for at run time (Chromium 102,
Firefox 128), and a conditional `get` of the browser's own (Chromium 108,
Firefox 119).

## 7. Configuration and commands

| Setting | Where | Default | Meaning |
| --- | --- | --- | --- |
| `serve_passkeys` | `[[database]]` | `false` | Serve this database's passkeys (§ 4.1) |
| `confirm_prompt` | `[passkeys]` | none; required once a database opts in | The approval program, dmenu style (§ 5.3) |
| `confirm_prompt_timeout` | `[passkeys]` | `prompt_timeout` | How long the approval prompt may stay open unanswered before it is killed and the sign-in refused |
| `relying_party` | `[[database.passkey]]` | required | Which site the override is for, as `kpa passkeys` prints it. Matched exactly, and within that database only |
| `confirm` | `[[database.passkey]]` | `"always"` | `"always"`, `"once"` or `"never"` (§ 5.3) |
| `autofill` | `[[database.passkey]]` | `false` | Answer a page of this site that waits for a passkey, as its button is answered (§ 6.5) |

An override that matches no passkey in its database is a warning in the
log, not an error: the database may not have been unlocked on this machine
yet. Overrides under a database without `serve_passkeys = true` are a
config error. `serve_passkeys` and `serve_logins`
([`browser.md`](./browser.md) § 8) are apart: a database can serve
either, both or neither.

```toml
prompt = ["sh", "-c", "exec fuzzel --dmenu --password --prompt \"$KPA_PROMPT_MESSAGE\""]

[passkeys]
confirm_prompt = ["sh", "-c", "exec fuzzel --dmenu --prompt \"$KPA_PROMPT_MESSAGE\""]

[[database]]
name = "personal"
path = "~/vaults/personal.kdbx"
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
path = "~/vaults/work.kdbx"
# No `serve_passkeys`: this database's passkeys are never served.
```

**`kpa passkeys`** lists the passkeys kpa finds, and signs nothing:

```
$ kpa passkeys
SITE             ACCOUNT    DATABASE
github.com       alice      personal
github.com       alice-ci   personal
git.example.org  alice      personal
gitlab.com       a.martin   work

Skipped:
  personal  Old forum  an algorithm kpa doesn't sign with

Not served, without serve_passkeys: work
Locked: archive, 3 passkeys at its last unlock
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
  of hashes holds (§ 4.3): all kpa knows of a database until it unlocks.
- **Options**: `--database <name>` keeps to one database. `--toml` prints
  instead a `[[database.passkey]]` block per site, grouped under its
  database, with the `confirm` and `autofill` in force, to paste into the
  config and edit. `--json` prints the daemon's answer.

It sends one request, `passkeys`, which reads like `ssh_keys` but isn't
activity: a listing doesn't keep a database unlocked. It returns titles to
the caller and keeps them out of the log, leaves out a title or a site's id
the user marked protected, and never returns a credential id, a user
handle or a key.

## 8. Setting up

Nothing is installed for passkeys beyond the extension and its host
([`browser.md`](./browser.md) § 9), and nothing from the system: no group,
rule or kernel module. Two steps:

1. A database opts in with `serve_passkeys = true`, and
   `[passkeys].confirm_prompt` names the approval program (§ 7).
2. In each browser profile, the extension's settings page has `Sign in
   with passkeys from kpa`. Turning it on makes the browser ask to allow
   the extension on every site, unless the badge has that access already
   (§ 6.1).

The pages loaded from then on send kpa their passkey requests.

**Day to day**

| Action | What happens |
| --- | --- |
| "Sign in with a passkey" on a site, vault unlocked | kpa asks `Approve sign-in to github.com as "alice"?`. Allow signs in. No browser dialog opens |
| The same, vault locked | kpa asks `Unlock database personal to sign in to github.com?`, then for the approval |
| A site with two accounts | kpa asks `Sign in to github.com with which account?` and lists them |
| A site with `confirm = "once"`, used earlier in this unlock | The sign-in goes through with no prompt |
| Opening the login page of a site with `autofill = true` | kpa asks as it does for the site's button, once the tab is in front. `Deny` leaves the page as it was, for a password or the browser's own passkeys |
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
request from the browser can change the vault. `TODO.md` lists it as an
idea.

## 10. Claims

What this design claims and what it accepts, in the terms of
[`threat-model.md`](./threat-model.md), which doesn't carry them yet. The
extension's own claims are [`browser.md`](./browser.md) § 10's. These are
what passkeys add, and what they change of those once turned on.

**The boundaries** are the extension's: the browser socket (TB-9), whose
untrusted side is every process of the user, the host a browser starts
among them; and the page (TB-10, ACT-13), whose untrusted side, once
passkeys are on, is also everything it sends the page script and the
relay. Requests are untrusted bytes on both. An assertion is a signature
the user may not have intended (A-6), as an SSH signature is.

**Claims**

- **Off by default.** Until the user turns passkeys on in a browser
  profile, nothing of this doc runs in a page there, and every claim of
  [`browser.md`](./browser.md) § 10 holds unchanged, G-16.2 included. The
  badge's access alone starts no passkey script.
- **Read-only holds** (G-1). No request writes a database. The one file kpa
  writes for passkeys is the cache of hashes, in its own cache directory,
  beside the SSH key cache.
- **A passkey's private key never leaves the process** (G-3). Only
  assertions do, only on the browser socket, only for databases that opt
  in. `databases` hands the attribute out as a derive-only value in every
  database, as it does a TOTP seed and an SSH key (G-3.5, G-3.6), so
  `list` doesn't name it, `copy` refuses it, and the build allows one
  reader of it.
- **A sign-in needs an unlocked database that opts in, and the approval its
  site's `confirm` asks for**, as G-13 has it for an SSH signature. By
  default that is a prompt naming the site and the account for every
  sign-in. The rule is the same however the page asks. An on-demand
  unlock is a prompt the user answers. Vault content cannot change a
  site's policy.
- **The origin is the browser's, and kpa checks it** (§ 6.4). A page can't
  name its own origin, and gets no signature for a site its origin isn't
  under. The client data kpa signs names that origin.
- **A page gets only the answer to its own request.** It can start a
  passkey request, as it can call the browser's own; it still can't list
  or fill logins (G-16.2, G-16.3). A refused request tells it nothing
  beyond the refusal, a request handed to the browser looks to it as if
  kpa had no passkey, and a page that waits is told nothing unless it is
  signed in to.
- **The extension reaches one request more** (G-16.1): a sign-in. It still
  can't `list`, `copy` or approve an SSH signature, can't list a site's
  passkeys, and can't reach those of a database that doesn't opt in.
- **No prompt where nobody can see it** (G-12). Prompts are on screen only,
  for a requester on the desktop while the display session is active and
  unlocked, and kpa signs nothing otherwise, `"never"` passkeys included.
- **A lock ends it** (G-5, G-6). Approvals and open prompts go with the
  database, and kpa keeps no parsed key between sign-ins.
- **Nothing from a vault is persisted but hashes** (G-4): the cache holds
  the two hashes of § 4.3. The extension stores its two switches (§ 6.1),
  which G-4.6 has as none, and nothing of a vault.
- **The request is only data** (G-11). It is bounded and its decoder is
  fuzzed. A passkey entry is file input like any other
  (G-9): a crafted key is skipped. An account name is entry content
  (G-10): a prompt carries it display-safe.

**Accepted**

- **A site's id and an account name are shown.** kpa shows a passkey by
  the two attributes that name it (§ 4.1): in `kpa passkeys` and in its
  prompts. Both are a custom field's value, which the
  threat model has as secret content (A-2). kpa treats them as it does an
  entry's URL and username (A-3), and leaves out one the user marked
  protected.
- **Turned on, the extension can read and change every site**, and pages
  can tell it is installed (§ 3). A compromised extension, such as a
  release package that carried other code (ASM-10), gets every page the
  user opens, the passkey requests and assertions among them, never a
  private key.
- **Any process of the user can reach the socket and ask for a sign-in,
  for any origin it claims** (NG-1, T-18). What it gets is what the site's
  `confirm` allows: a prompt the user sees by default, a silent signature
  for a `"once"` passkey already approved and for every `"never"` one. The
  prompt is visibility, not a boundary, inside the uid.
- **Any process of the user can list the passkeys** of an unlocked
  database, through the control socket's `passkeys`, as it can list every
  entry's username.
- **The browser is trusted for the origin** (ASM-9), as it is by every
  security key and every extension. The prompt shows the site's id kpa
  signs for, and a look-alike domain has no passkey in the vault to match.
- **A site's own pages can raise its prompt**, and again after a deny. A
  page of a site the vault has a passkey for, a hostile script on it
  included, can start a request that ends in kpa's approval prompt, or in
  a signature with no prompt where `confirm` allows one. Sites of other
  origins can't, and closing the tab ends the prompt (§ 6.6).
- **`autofill` makes that the site's usual behaviour.** The prompt then
  comes as the login page opens, unasked, so a key meant for the page can
  answer it. With `"once"` or `"never"` beside it, opening the page signs
  in. Neither gives a page more than asking the button's way does (§ 5.3).
- **A page can make the extension ask kpa** (T-28), about its own origin,
  one request at a time and at most about twice a second (§ 6.2). The
  answer for a site kpa has no passkey for is the browser's own dialog.
- **Whoever writes entries in a served database can add an account.** An
  entry planted in a shared vault shows up as one more account for its
  site, in the prompt, under the name its author chose (ACT-4, T-13).
- **Prompts on demand** (T-23, NG-7, NG-8). Only a request for a site the
  vault or a cache has a passkey for raises one, one at a time, with
  timeouts. There is no backoff.
- **The log names the site of a sign-in** (§ 5.5), where G-4.1 keeps a
  fill's site out of it.
- **"User verified" is the unlocked database** (§ 5.4), not a check per
  sign-in.

## 11. Code

A subsystem, additions to the browser front end and the extension, and
small additions to others ([`module-structure.md`](./module-structure.md)).

| Part | Is | Uses |
| --- | --- | --- |
| `passkeys` | what `control` and the browser front end share about passkeys: finding them in an open database, the cache of hashes, making an assertion | `databases` (reads only), `host_name`, `config`, `paths` |
| `host_name` | whether a string is a host name in the form a browser gives one, for a site's id and for a page's host | nothing |
| `frontends::browser::passkeys` | the request, the origin check and the client data, the candidates, the sign-in flow, the `"once"` approvals, the prompts | `databases`, `passkeys`, `authz`, `prompt`, `cancel`, `display_session`, `config` |

```
src/
  passkeys/
    mod.rs              Passkey, and what the subsystem exports
    find.rs             finding passkeys in an open database
    reason.rs           why an entry is skipped
    decode.rs           base64 and base64url, as clients write them
    key.rs              the private key: PKCS#8 in, a signature out
    assertion.rs        authenticator data and the signed assertion
    cache.rs            the cache of hashes
  host_name.rs          a host name in a browser's form
  frontends/browser/passkeys/
    mod.rs              the request
    site.rs             the site's id against the page's origin
    client_data.rs      the client data kpa signs
    candidates.rs       the passkeys that can answer, and where they are
    sign_in.rs          the sign-in flow (§ 5.2)
    approvals.rs        "once" approvals, per database and unlock
    prompts.rs          the questions and their data
extension/
  passkey-page.js       the replaced calls, in the page's world
  passkey-relay.js      between the page script and the background; a waiting request
  background.js         the two settings, registering the scripts, a relay's requests
  options.html, options.js
                        the passkeys switch; both switches stored
```

- **`databases`** hands the private-key attribute out as a derive-only
  value, with the TOTP seeds (§ 4.2). `passkeys` reads everything else
  through `Open::entries()`, `Entry::fields()` and `Entry::in_recycle_bin`,
  like any reader.
- **`config`** has `serve_passkeys` and `[[database.passkey]]` on
  `[[database]]`, and the `[passkeys]` table (§ 7).
- **`control`** gains the `passkeys` request and its report.
- **`prompt`** gains a program that answers with one of several lines kpa
  wrote, for the account prompt. The SSH agent's confirm program answers
  `Allow` or `Deny` only.
- **`cancel`** gains a token that is cancelled once any of several is: an
  account prompt listing several databases ends when any of them locks,
  and a passkey request's prompt when its requester leaves too.
- **`transport`** tells a handler when its requester has closed the
  connection, and a passkey request ends its prompt then (§ 6.6). The
  host's relay watches its stdin while it waits for an answer.
- **The browser front end's** socket is bound when a database serves
  logins or passkeys. Its other requests don't change.
- **Lock state.** The passkey approvals are an observer, registered with
  the others that hold what must die with a lock. The cache is written by
  an observer of `passkeys` that hears `unlocked`.
- **Portability.** Nothing here is OS-specific: the extension and its host
  carry over to macOS, so Chromium and Firefox there serve passkeys with
  the same code. `passkeys` takes a site's id, a hash and an allow list and
  returns an assertion, and knows nothing of browsers, so a front end for
  an OS credential service sits over it without changing it.
- **Dependencies.** One new crate, `pkcs1`, which `rsa`'s PKCS#8 parsing
  needs. `p256`, `ed25519-dalek` and `rsa` are in the tree through
  `ssh-key`; kpa names them directly, at the same versions, for their
  PKCS#8 parsing, with `ed25519-dalek`'s `zeroize` so a dropped key is
  wiped. `rsa` 0.10 is constant-time (T-22).
  The passkey scripts add no library to the extension.

**Testing**

Each kind of test is one [`browser.md`](./browser.md) § 11 describes, with
passkeys added to it.

- **`passkeys`** alone: entries as each client writes them (the three
  algorithms, keys without line breaks, both flag spellings, the older
  attribute names), every skip reason, and assertions checked against the
  public key.
- **The requests** against a real `Databases`, with scripted prompts,
  through the browser socket (`tests/browser.rs`): the origin rules, the
  client data's bytes, each step of § 5.2, and a waiting request with
  `autofill` on, off, and on in one database of two, under each `confirm`.
  The races are tests: a lock while a prompt is up, a connection
  closed while a prompt is up, a lock between the approval and the
  signature, the display session locking mid-request. `kpa passkeys` is
  tested through the control socket, and `copy` and `list` for the
  private-key attribute.
- **The host**: stdin closed while it waits for an answer closes its
  connection to the socket.
- **Fuzzing**: `browser_request`, the socket's decoder, covers the
  request, and a target of its own reads passkey entries (attributes and
  keys).
- **The extension's Node tests**: the two switches over one access, in
  each order, with the access taken back and granted in the browser's
  settings, and an install with nothing stored; the scripts registered and
  unregistered; which calls go to kpa and which to the browser; aborts and
  timeouts; the bound per tab; a waiting request held until the tab is in
  front, sent once per document, ended by a request from the button, and
  never answering the page with an error; a relay's message refused for
  anything but a sign-in, from a frame of another origin and while
  passkeys are off; and the popup listing no passkey.
- **In real browsers** (`extension-find`): the objects a page receives
  from the page script (`instanceof PublicKeyCredential`, `toJSON()`), the
  browser's own `get` reached for what kpa doesn't take, the page script
  there before a page's first script, and the opt-in from the settings
  page with the badge on and off.
- **End to end** (`browser-e2e`): passkey sign-ins in Chromium and Firefox
  against pages the VM serves on `localhost` names, with a script for the
  approval program: from the site's button with an unlocked database and
  with one unlocked on demand, a site with two accounts, a deny, a site
  kpa has no passkey for, and a page that waits: signed in to with
  `autofill` on, left to the browser without it, and still waiting after a
  deny. The test turns the setting on as it grants the access,
  standing in for the switch, and the server verifies each assertion
  against the passkey's public key.

## Sources

- [Web Authentication, Level 3](https://www.w3.org/TR/webauthn-3/)
- [`optional_host_permissions` (MDN)](https://developer.mozilla.org/en-US/docs/Mozilla/Add-ons/WebExtensions/manifest.json/optional_host_permissions)
- [`scripting.registerContentScripts()` (MDN)](https://developer.mozilla.org/en-US/docs/Mozilla/Add-ons/WebExtensions/API/scripting/registerContentScripts)
