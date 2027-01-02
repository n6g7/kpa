# kpa — the browser extension

kpa fills usernames, passwords and TOTP codes into websites' login forms,
through its own extension for Chromium-based browsers and Firefox. The
user opens the extension from the browser's toolbar, which lists the
logins whose URL matches the page; picking one fills it. The extension
reaches `kpa serve` through a native messaging host: a small program the
browser starts, which relays each request to kpa's browser socket.

The browser socket and the host's relay are `frontends::browser` in `crates/kpa/src/`,
the host is `crates/kpa/src/bin/kpa-browser-host.rs`, and the extension is
`extension/`. § 11 lists the files and how each is tested.

It follows `copy`'s rules ([`headless.md`](./headless.md) § 5): a secret
leaves only for a requester on the desktop, while the display session is
active and unlocked, and a fill asks nothing more of the user than a
`copy` does. A locked database is unlocked on demand, on screen. The same
socket signs a page in to a site with a passkey a database holds, once the
user has approved it on screen unless the site's `confirm` says otherwise
(§ 8), and unlocks a locked database that holds one first (§ 7.5). The
extension sends that request for a user who turns passkeys on in its settings
(§ 6.5).

## 1. Overview

- **The browser's own UI starts every fill.** The extension's toolbar
  button, or its keyboard shortcut, opens a popup listing the page's
  logins, and Enter fills the first. Nothing of the extension runs in a
  page until the user opens the popup on its tab, so a page can't trigger
  it or tell it is installed before then, and has no menu of the
  extension's to draw over (§ 3). The exceptions are the badge and passkeys,
  which the user may turn on (§ 5.8, § 6.5).
- **It shows what a pick fills.** The fields a pick would fill are
  highlighted in the page, and each login in the popup says which of them
  it fills, so a page kpa reads wrong is seen before the pick (§ 5.2,
  § 5.3).
- **Entries match by host.** An entry's URL, and the extra URLs some
  clients store beside it, match a page on the same host or a subdomain
  of it, over the same scheme or an upgrade from `http` to `https` (§ 4).
- **A search reaches the other logins.** The popup's search field looks
  for what the user types in every unlocked database that serves logins,
  and a pick of a result fills it although its URL doesn't name the page,
  or it has none: kpa skips the URL rule for it and nothing else (§ 5.1,
  § 5.5).
- **One pick fills what the page shows**: the username, the password and
  a one-time code, whichever of the three the page has a field for, in a
  login form. A sign-up form gets nothing. It never submits the form. A
  login spread over several pages is one pick per page (§ 5.4).
- **No prompt for a fill.** Picking the login is the request, as running
  `kpa copy` is. The log names the entry and fields, as for a copy (§ 5.5).
- **Locked databases are offered for unlock.** Under the matches from the
  unlocked databases, the popup lists each locked database, and picking
  one raises kpa's password prompt on screen (§ 5.6).
- **An optional badge.** The toolbar icon can show how many logins kpa has
  for a page that has a login form. It is off by default, and the user
  turns it on in the extension's settings by allowing the extension to look
  at every page (§ 5.8).
- **Optional passkey sign-in.** With the second switch of the settings turned
  on, the extension takes a page's request to sign in with a passkey from a
  site's button. kpa signs it for a site it holds a passkey for, once the user
  approves it on screen unless the site's `confirm` says otherwise (§ 8), and
  offers to unlock a locked database that holds one. A login page that waits
  for a passkey, for passkey autofill, is answered the same way for a site whose
  `autofill` is on (§ 6.5). Every other request stays the browser's (§ 6.5).
  [`passkeys.md`](./passkeys.md) is the reference for passkey sign-in as a
  whole.
- **Every database serves logins unless it opts out** with
  `serve_logins = false` (§ 8).
- **kpa decides what matches.** The extension sends the page's origin, as
  the browser reports it, and kpa answers with the matching logins and,
  for a fill, with only the fields asked for, of an entry that matches or
  that a search found.
- **Its own socket**, `kpa/browser` in the socket directory
  (`$XDG_RUNTIME_DIR` on Linux, `~/Library/Application Support` on a Mac),
  which speaks only
  what the extension needs, with a version of its own: the one socket
  whose responses carry a secret (§ 7).
- **No store listings.** Chromium-based browsers load the extension
  unpacked. Firefox installs a package Mozilla has signed without listing
  it, attached to each kpa release (§ 9). Listings on the Chrome Web Store
  and addons.mozilla.org are a requirement of 1.0.0
  ([`ROADMAP.md`](../ROADMAP.md)).

## 2. Use cases

**Served**

- Signing in to a site from Chromium, Google Chrome, Brave, Vivaldi or
  another Chromium-based browser, or from Firefox, with the extension
  installed: a username and password form, a username page followed by a
  password page, and a code page after either.
- A login form in a frame of the page's own origin.
- A login whose URL isn't the page's, or that has none, found by a search
  in the popup.
- Several logins for one site, each listed with its title, username and
  database.
- Signing in to a site with a passkey kpa holds, from the site's own "sign in
  with a passkey" button, or, for a site whose `autofill` is on, as its login
  page opens, with passkeys turned on in the extension's settings (§ 6.5).

**Not served**

- **Saving or updating a login.** kpa is read-only ([`design.md`](./design.md)
  § Scope). The extension never offers to save what a form submits.
- **A form in a frame of another origin**, such as a sign-in frame a page
  embeds from its identity provider. The extension can't reach it (§ 6.2).
- **HTTP authentication dialogs**, which the browser draws, not the page.
- **A browser outside the desktop**, such as one in a remote desktop
  session, and any request while the screen is locked
  ([`headless.md`](./headless.md) § 3).
- **Flatpak and Snap browsers** (§ 9.5).
- **Pages other than `http` and `https`**: `file:`, a browser's own pages,
  another extension's.
- **Creating a passkey**, which is the browser's own (§ 6.5).
- **Passkeys listed under a username field.** Neither browser lets an extension
  add a line there. A page that waits for a passkey is answered with kpa's
  prompt instead, for a site whose `autofill` is on (§ 6.5), and by the
  browser's own list in every case.

## 3. Why an extension, and why only through the toolbar

Desktop browsers on Linux take no outside password provider. Their own
password managers keep their own stores, and the routes below the browser
(an emulated security key, `credentialsd`) carry passkeys, never
passwords. So kpa reaches the page through an extension. On a Mac the
extension serves Firefox and the Chromium-based browsers, and the route
below that serves the rest is turned down (below).

An extension can't open a Unix socket. It reaches a local program either
over HTTP or a WebSocket to `localhost`, or through native messaging,
where the browser starts the program and talks to it over its stdin and
stdout. kpa has no network surface and gains none
([`threat-model.md`](./threat-model.md) ACT-2), so it takes native
messaging.

**Not a KeePass client's extension.** kpa could speak the native messaging
protocol of a KeePass client's existing extension and need no extension of
its own. That extension asks for a page's logins as each page loads, draws
its menus inside pages, offers to save logins, and keeps the key it pairs
with in the database, which kpa never writes. Its protocol and behaviour
belong to another project, so every rule below would be that project's.

**Not a credential provider (macOS).** Safari starts no native messaging
host: its extensions talk only to an app extension in their own app. And
macOS's own AutoFill, which Safari and native apps use, takes credentials only
from a credential provider extension. That is a plug-in in an app bundle,
signed with an entitlement Apple grants to paid developer accounts, and it
suggests logins from an index of sites and usernames the provider hands the
system ahead of time, kept on disk outside the database. kpa has neither the
app nor the index, and would need a signed bundle, a paid membership and a
second copy of database metadata on disk, against its rule that nothing of a
database but public keys and hashes is persisted. So Safari and the password
fields of native apps aren't served, and an app that signs in through a
browser window is served by the browser's extension.

**Not a menu in the page.** Most extensions put a menu under a page's
login fields, which needs a script in every page and permission to read
and change every site. A menu drawn inside a page can be clickjacked: the
page hides it, or covers it with bait of its own, and the user's click on
the bait lands on the menu's fill. That works against inline menus of most
password managers (Tóth, DEF CON 33, 2025), and the fixes vendors shipped
are partial. A popup is drawn by the browser, outside the page, so a page
can neither hide nor cover it. The toolbar route costs the suggestions
under the field, and forms in frames of another origin (§ 6.2). In return:

- the extension asks for no permission to read or change sites, only
  `activeTab` for the tab the user opened it on. Its optional host
  permissions are the user's to grant, for the badge and for passkeys
  (§ 5.8, § 6.5);
- nothing of the extension runs in a page until the user opens the popup
  on its tab, so pages can't detect it before then, and a hostile page
  can't start a fill. With the badge on, a content script runs in every
  page and changes nothing in it (§ 5.8). With passkeys on, two scripts run
  in every page and replace `navigator.credentials.get` there: a page can
  tell the extension is installed, and can start a passkey request: it
  reaches kpa, which signs only for a site it holds a passkey for, asks the
  user on screen first unless the site's `confirm` says otherwise (§ 8), and
  hands any other site back to the browser. A page
  still can't list or fill logins (§ 6.5).

## 4. Which entries match a page

### 4.1 The page's origin

A tab shows one page, which can embed other pages in frames
(`<iframe>`), each with an origin of its own. The extension takes the
origin of the page the tab shows from the browser (the tab's URL, which
`activeTab` grants), never from the page's own scripts, and sends it to
kpa. kpa serves `http` and `https` origins only: a scheme, a host and a
port, the port being the scheme's default when the URL names none. The
host comes in its ASCII form, IDN hosts as punycode. A host is an IP
address, or a name of letters, digits, `-` and `_` between non-empty
labels, at most 253 bytes long, so a prompt can show it whole. Anything
after the port (a path, a query, user info) is ignored. A request for any
other origin is `malformed_request`.

### 4.2 An entry's URLs

An entry's URLs are its `URL` field and every custom field whose name
starts with `KP2A_URL` (`KP2A_URL`, `KP2A_URL_1`, …), the extra URLs
Android KeePass clients write and desktop clients read. Protected values
count: matching reads them inside kpa, and only the fact of a match
leaves.

Each value is read as a URL:

- A value without a scheme is an `https` URL: `example.com/login` is
  `https://example.com/login`. A value starts with a scheme when it begins
  `<scheme>:` and what follows isn't a port, so `example.com:8443/login`
  is a host and a port, and `mailto:me@example.com` has a scheme.
- A scheme other than `http` and `https` (`androidapp://`, `ssh://`) is
  ignored.
- The host is lowercased, put in its ASCII form and stripped of a trailing
  dot. The path, query, fragment and user info are ignored.
- A port is the one the URL names. A URL that names its scheme's default
  port (`https://example.com:443`) names none.
- A value that doesn't parse as a URL with a host, such as a pattern with
  `*` in it, is ignored, and so is one whose host isn't a host as § 4.1
  defines it.

### 4.3 The rule

An entry's URL matches a page when all three hold:

- **Host:** the page's host is the URL's host, or a subdomain of it on a
  label boundary. An IP address matches only itself.
- **Scheme:** an `https` page takes `https` and `http` URLs; an `http`
  page takes only `http` URLs. A secret saved for a site's `https` pages
  never goes to an unencrypted one.
- **Port:** if the URL names a port, the page's port is that port. A URL
  that names none takes any port.

| Entry URL | Matches | Doesn't match |
| --- | --- | --- |
| `example.com` | `https://example.com`, `https://login.example.com`, `https://example.com:8443` | `http://example.com`, `https://notexample.com`, `https://example.org` |
| `https://login.example.com/sso` | `https://login.example.com`, `https://eu.login.example.com` | `https://example.com`, `https://www.example.com` |
| `http://router.lan` | `http://router.lan`, `https://router.lan` | |
| `https://192.168.1.1:8443` | `https://192.168.1.1:8443` | `https://192.168.1.1`, `https://192.168.1.10:8443` |

No public suffix list: an entry is the user's own statement of where it
belongs, and the rule never widens it beyond the host it names. An entry
whose URL is a public suffix (`com`, `github.io`) matches every site under
it; § 10 says what that gives its author.

An entry matches if any of its URLs matches. The rule decides which
entries `logins` offers for a page and what a fill is checked against. A
`search` also lists entries it doesn't match, marked as such, and a fill of
one of those skips the rule (§ 5.5).

### 4.4 Which entries are offered

An entry is offered when one of its URLs matches and it can be filled at
all:

- its database is unlocked and doesn't set `serve_logins = false`;
- it isn't in the recycle bin;
- neither it nor a group above it carries the custom data
  `BrowserHideEntry` set to `true`, a KeePass client's mark for an entry
  kept out of browsers;
- it has a username, a password or a TOTP seed.

A search finds an entry under the same conditions, without the URL rule.

kpa doesn't read the per-site allow and deny lists a KeePass client keeps
in an entry's custom data: they record that client's own prompts, and kpa
has none. Expired entries are offered, as `list` and `copy` serve them.

### 4.5 Order

The matches come in this order: an entry whose URL's host is the page's
own before one that matches through a parent domain, the closer parent
first; then by title, without regard to case, an entry whose title isn't
shown (protected or empty) first among its ties, so a protected title never
decides an order; then by the databases' order in the config.

## 5. Filling

### 5.1 The popup

The user opens the popup from the extension's toolbar button or its
keyboard shortcut: `Alt+Shift+K`, or `Command+Shift+K` on a Mac, unless
they set another in the browser's settings (Firefox: `about:addons`, Manage
Extension Shortcuts; Chrome: `chrome://extensions/shortcuts`). A browser
applies the suggested shortcut only on a fresh install and owns it after
that: no policy sets it and kpa has no setting for it. The Mac doesn't use
Option, because Option plus a letter types a character into a focused field
instead of running the command (Mozilla bug 1743946).

Until the popup is opened, while the badge (§ 5.8) and passkey sign-in (§ 6.5)
are off, nothing happens: kpa isn't asked, and nothing of the extension runs
in the page.

Opening the popup sends kpa a `logins` request for the tab's origin
(§ 7.4). The popup shows:

- a header: kpa's icon, `kpa` and the page's host, plain `http` marked, and
  at its right end a gear button, `Settings`, that opens the extension's
  options page (`runtime.openOptionsPage()`) and closes the popup. Tab
  reaches it, and it doesn't take the focus when the popup opens;
- a search field, once kpa has answered the listing (below);
- a status line, toned as information, warning, error or waiting, saying
  why there is nothing, when that is so: no login for the site (in an
  unlocked database, when some are locked), a page that isn't `http` or
  `https`, a browser outside the desktop or under a screen lock
  (`no_display`), `kpa serve` not reachable or the host not installed, or a
  kpa that speaks another version of the protocol;
- a thin legend of the highlight's colours (§ 5.3);
- one row per match: its number, a 16 by 16 icon, its title and username,
  its database, and three squares that say which of username, password and
  code a pick fills (§ 5.3). As in `list`, a protected title or username is
  left out, and every string is shown as text, never as markup. The icon is
  the entry's own image when it has a custom one (§ 7.4), drawn as an
  `<img>` with no alt text, since the title names the entry, and Lucide's
  `key-round` (ISC), inline in the text's colour, for every other row: an
  entry with a standard icon too, since the popup has no glyph per standard
  number. An image is drawn only from a `data:` URI of `image/png`,
  `image/jpeg` or `image/gif` with strictly valid base64; any other answer
  shows the key and builds no image. The popup fetches no favicon, the
  page's or the browser's, and asks for no permission for icons; The database's name is
  left out of every row when all the logins and Unlock lines shown come
  from one database, since the popup can't see the databases that have
  nothing to show;
- under them, one `Unlock <database>` line per locked database that serves
  logins, whether or not anything matched, numbered on from the logins;
- a footer of the keys below.

The popup follows the browser's colour scheme, has square corners, and is
plain HTML, CSS and JavaScript, with nothing fetched.

The popup takes the keyboard, and the focus is in the list or in the
search field. It starts in the list. Lines are numbered in the order
listed, the logins and then the Unlock lines, the first nine only. In the
list, the first login a pick can fill (§ 5.3), the one picked on the
previous page first and marked `last pick` when there is one (§ 5.4), is
selected, marked by a bar and a tint, so the shortcut and then Enter fill
it; with no such login, the first Unlock line is selected, so Enter
unlocks it. The arrow keys move the selection among the lines a pick or an
unlock can use, 1 to 9 pick the line of that number, Enter picks the
selected line, a click picks a line, and Esc closes the popup. `/`, or the
up arrow on the first line, goes to the search field. A login a pick can't
fill is listed as having nothing to fill, and neither a click nor its
number picks it. A second unlock while one waits for its prompt is ignored.

**Search.** The search field is under the header, and absent when kpa
can't answer the listing (no daemon, no host, another version, no
display), since it couldn't answer a search either. `/` goes to it. What is
typed goes to kpa as it is typed (`search`, § 7.4), trimmed and at most 64
characters, and the results take the place of the page's logins. The Unlock
lines are hidden while results show, since locked databases aren't
searched. An empty field brings the page's logins back, and an answer to an
earlier query that arrives after a later one is dropped.

A result is a row like a login's: its number, icon, title and username, where it
belongs, its database (when the results come from more than one) and the
three squares of what a pick fills. Where it belongs is the host kpa gives,
or `no URL`. For a result that doesn't match the page, the host is in the
warning colour with a ⚠ in front, and its `title` and accessible name say
`not this site`. The status line says how many entries match, `No entry
matches “…”` when none does, or, at kpa's cap of 20 results, that these are
the first 20 and to type more to narrow them. When there are results and
the page has nothing the popup can fill, the status line says that instead
(§ 5.3).

In the field the keys are the text's, so the digits are text, except
these. Enter picks the selected result. The down arrow, Tab (without Shift)
and Esc leave the field for the list, with the query and its results as
they were; the field doesn't move the selection itself, so the down arrow
only leaves it. Firefox closes a popup on Esc before the page sees the key,
so there Esc from the field closes the popup.

The focus is marked. With it in the field, the field has an accent ring
and the list's selected row is lightly marked; with it in the list, the
field is dimmed and the selected row has the full bar and tint. The
footer's hints follow the focus: in the list `↑↓ select`, `Enter 1–9 pick`,
`/ search` and `Esc close`, and in the field `↓ Tab results`, `Enter fill`
and `Esc list`, which reads `close` in Firefox, told by whether
`runtime.getBrowserInfo` exists.

A pick of a result fills like any other, with no prompt, and tells kpa the
entry comes from a search (`from_search`, § 5.5). If the page moves on, or
the result has gone (`not_found`, `locked` or `stale`), the popup searches
again.

### 5.2 Finding the fields

When the popup lists a login, the extension runs the find script
(`finder.js`, which finds the fields, and `find.js`, which highlights them)
in the page the tab shows, to find the fields a pick would fill. kpa is
asked first because the script touches the page (§ 5.3), so it runs only on
a site kpa has a login for. For a page kpa had none for, it runs once a
search has found something, which the user asked for (§ 5.1). It looks
through the page, its frames of the same origin, and the shadow roots in
both, closed ones included (the subtrees a web component keeps out of the
page's own queries). Only HTML elements host a shadow root, so an SVG icon
doesn't end the walk.

A field counts only if it passes the visibility check and the user can
type into it: enabled, not read-only, at least 10 pixels wide and high, not
hidden by `display`, `visibility` or an opacity under 0.7 on it or on any
element it is drawn inside, and the topmost element at its centre is the
field or its label. The elements it is drawn inside are its parents, and
for a field slotted into a shadow root the slot and the parents of the
slot, in every shadow root, closed ones too. A form a page keeps out of
sight gets nothing. The script asks the browser what is at a field's
centre, which it can answer only for what is in the window, so a field
below the fold doesn't count and the popup says to scroll to the form. A
field in a frame counts only if the frame does: the frame is not hidden,
not smaller than 10 pixels, and is the topmost element at the place in its
parent that the field's centre is drawn at, so a cover over the field
alone refuses it, however the rest of the frame looks. The place is
found by moving and scaling the point through the frame's border and
padding, and through each frame above it in turn; a frame that is rotated,
skewed, mirrored, in 3D, zoomed or moved along an offset path has no such
place, and its fields don't count.

The check is there for the fields an honest page hides. Against a page that
hides a field on purpose it is a best effort: a `filter` or a `mask` that
makes a field transparent, an opaque cover that lets clicks through, a label
drawn over the field, and a field styled to look like the page are all
fields the check offers. They can't be refused, since honest pages do the
same: a login page may hide its inputs with `filter: opacity(0)` and let
their labels stand in for them, and a `filter` is on cards, on floating
labels and on whole pages. A page that does this gets the value the user
picked for its own origin, which the popup said it would fill (T-26 in
`docs/threat-model.md`). Fields that fail the test
are left out before the form is classified: a form whose password field is
hidden can still be a username page.

The fields come from one form: the one holding the field the user last
focused, if it has a field to fill or reads as a sign-up, else the first in
the page that has a field to fill, else the first sign-up form. The inputs
outside any `<form>` count as one form per document. A form's words are
its id, name, class, role and action, the headings in it and its submit
button's text; a field's are its name, id, placeholder, `aria-label` and
labels.

A form with a password field (`<input type="password">`) is one of three
kinds:

- **A sign-up form**: every password field is marked
  `autocomplete="new-password"`; or, with none marked, it has two password
  fields (a password and its confirmation) and doesn't read as a password
  change; or no password field is marked `current-password` and its words
  read as a sign-up (`register`, `sign up`, `create account`, `join`, …)
  and not as a sign-in. A `current-password` mark outweighs words such as
  `join` in a class name.
- **A change-password form**: a field marked `current-password` beside
  one marked `new-password`; or, with none marked, three password fields
  (the current password, the new one and its confirmation), or two in a
  form whose words read as a password change (`change password`,
  `current password`, …).
- **A login form**: any other.

kpa fills login forms, and the current password alone of a
change-password form. A sign-up form gets nothing, since kpa never saves a
login (§ 2), and the popup says the page looks like a sign-up. In the form
it fills:

- **Password**: in a login form, its password field, the one marked
  `current-password` if there are several, else the first; in a
  change-password form, the current password's field.
- **Username**, in a login form: the field marked
  `autocomplete="username"`, else one marked `email`, else the nearest
  text, email or tel field before the password.
- **Code**: the field marked `autocomplete="one-time-code"`; or a row of
  four to eight single-character fields (`maxlength="1"`), which take one
  digit each (§ 5.4), when the marked field is one of them or none is
  marked; else a text, number or tel field whose name, id, label or
  placeholder reads as a one-time code (`otp`, `2fa`, `verification code`,
  …) and not as a postal, promo or recovery code.

A form without a password field can still be a step of a sign-in split
across pages. It is a code page when it has a code field as above, and
otherwise a username page, whose field is the one marked
`autocomplete="username"` or `email`, else the one text or email field
whose name, id, label, placeholder or `aria-label` reads as a login
(`user`, `login`, `email`, …), in a form that doesn't read as a search, a
newsletter, a subscription or a sign-up, the field's own words counting
as well as the form's. A form's sign-up words count only if its words don't
also read as a sign-in, as for a form with a password: a sign-in page may
offer to create an account in a heading ("Or get started with a new
account"). Words are matched in English only.

What larger password managers add on top, kpa leaves out: predictions
from a server or a trained model, tables of per-site exceptions, and word
lists in many languages. They find the fields on more pages. kpa shows
what it found instead (§ 5.3), and a page it reads wrong is left to
`kpa pick` or `kpa copy`.

### 5.3 Showing the fields

Each field found is highlighted in its kind's colour, and the popup's
legend shows which colour is which. Each login's row says which of
username, password and code a pick fills, those the page has a field for
and the entry has a value for, as three squares in fixed slots in that
order: a square is filled in the colour of its kind's highlight when a
pick fills that kind, and is an empty outline when it doesn't. The position
says which kind, so the row reads without telling colours apart, and the
group says it in words as its `title` and accessible name (`fills username,
password`, or `fills nothing here`). A login with none is listed as having
nothing to fill, and can't be picked. When nothing is highlighted, the popup says why: the page
looks like a sign-up form, the script found no field it can see (scroll to
the form and open kpa again), or the script couldn't read the page.

The highlight is CSS only. It adds nothing to the page and moves nothing
in it, and the page's border is untouched. It has two parts:

- a faint 1 px outline in the kind's colour, drawn inside the field's edge
  so a parent that clips its content doesn't hide it, set as an inline
  style with `!important`;
- a halo of three lights, in the kind's colour, an accent and a colour
  between the two, 120° apart around the field and turning around it once
  every 4 seconds: an animation of the field's `box-shadow`. Under
  `prefers-reduced-motion` the lights hold still, as one steady glow in
  the kind's colour.

The find script takes the highlight off itself, so nothing outside the page
has to remember it, and a background the browser stopped can't leave it
behind. The field's inline outline goes back as the page had it and the
animation ends when the page's window gets the focus back (what closing
the popup does), on a `pointerdown` in the page, when the tab is shown or
hidden, and when a fill is done.

The page can see the highlight, and so tell the popup is open on its tab,
and it can remove it. That gains it nothing: a fill gives a page only a
login matched to its own origin, and the page can read every field it is
given, whichever kpa chose. The highlight is there to catch kpa's mistakes
on an honest page.

### 5.4 What a pick fills

1. **It asks kpa for the fields shown**, among those the entry has
   (§ 7.4): the kinds the page has a field for and the login has a value
   for, with the origin the logins were listed for, and, for a pick from a
   search, that the entry comes from one. The background reads
   the tab's origin again; if it isn't the one listed, it answers
   `origin_changed` and the popup lists again instead of filling.
2. **It fills them.** A second script (`fill.js`) writes each value into
   the field shown for it, after checking that the field is still in the
   page, still counts (§ 5.2), and that its document's origin is still the
   one kpa matched. The fields the find script found stay in the
   extension's isolated world, apart from the highlight, so a fill doesn't
   depend on the highlight still being up.
3. **It acts as typing would.** Each write raises the events a page's own
   code listens for: `focus` and `focusin`, the value, `input` and
   `change`, then `blur` and `focusout`, which wait for the next field to be
   written. A page's window that has no focus, as the page's hasn't while
   the popup is open, gets no focus events from `focus()`, so the script
   raises them itself where the browser didn't. The field written last is
   not blurred: it keeps the focus, so that when the popup closes and the
   page's window gets the focus back, the caret is in it (the password of a
   login form, the code of a code page, the last digit of a row, the
   username of a username page) and Enter submits the form. The page sees
   `focus` on that field twice, once from the fill and once from the browser
   when the window gets the focus back, with no `blur` between. A fill that
   leaves a kind alone keeps the focus on the last field it wrote, so
   closing the popup by hand lands there too. Before
   a kind is written, the blur of the field written before it has been
   raised and the kind's checks run again, since a page's blur handler may
   change the page: a field the page has removed or hidden by then is left
   alone. The script runs in the extension's isolated world (§ 6.1), where
   setting a field's value reaches the browser's own setter, below the one
   frameworks such as React put on their fields, so they see the change.

A field is left as it is when its `maxlength` is shorter than its value,
when it has gone from the page or stopped counting, and, for a row of
digit fields, when the row has no field for each digit of the code: a row
takes one digit each only when it has as many fields as the code has
digits. The popup then stays open and says which fields were left and why;
otherwise it closes once every value is written. A pick that kpa answers
with an error shows it under the list, and `not_found`, `locked` and
`stale`, which say the list is out of date, list again first.

It never submits the form (the focus it leaves is for the user's Enter),
never fills a field it didn't show, and keeps nothing. The TOTP code is
generated when kpa answers the fill, so it is current. A username page
followed by a password page, or a code page after the password, is another
pick from the popup on each page, and nothing is filled without a pick.

**A sign-in over two pages.** After a pick that wrote a username and nothing
more, the background keeps which entry it was, for that tab and for five
minutes, in the browser's session storage: in memory only, never on disk,
gone when the browser quits, and not reachable by pages or content
scripts. It keeps the entry's database, its uuid and the time, and no title,
username or value. A pick that wrote a password or a code ends the sign-in
and clears it; a pick that wrote nothing, a pick kpa refuses and a page that
moved on leave it as it was. Every write drops the picks that have expired,
those of closed tabs among them, so nothing listens for tabs closing, and a
tab's id isn't used again within a browser session, so a pick is never
offered to another tab.

When the popup next lists the tab's logins and kpa lists that entry for the
new page too, the answer says so (`previous: {db, uuid}`, § 7.4). The popup
puts that login first, selects it and marks it with a muted note, `last
pick`, whose title and accessible name read `picked on the previous page`, so
that Enter or `1` fills it, with the kinds of field the new page has. An
entry kpa doesn't list for the page, because it is another site's or was
found by a search, isn't offered: nothing is searched for, and nothing is
filled with `from_search`, on the user's behalf. A login the new page can
fill nothing of isn't moved.

The values go straight into their fields, not through the clipboard. A
copy reaches every program that reads the clipboard while it is offered
([`threat-model.md`](./threat-model.md) T-6), and can be pasted anywhere;
a fill reaches only the fields of the origin kpa matched.

**The values go to one document.** The listing says which document the
find script ran in, by the `documentId` the browser gives an injection's
result. The pick carries it, and both injections of a fill (the script and
the call that hands it kpa's values) name it as their target
(`documentIds`), and the browsers differ on what that pin does once the tab
shows another document. Firefox refuses an injection pinned to a document the
tab has replaced. Chromium refuses one after a reload and after a navigation to
the same URL, but delivers it, in the extension's isolated world, to the
document that replaced the listed one after a navigation to another origin, to
another page of the same origin, and after history back or forward. A
navigation within the document (a fragment, `pushState`) replaces nothing, and
neither browser treats it as a replacement.

The background therefore doesn't rely on the pin. The script's injection
carries no values, and its result names the document it reached; if that isn't
the listed one, the background answers `origin_changed` and never makes the
injection that carries kpa's values, and the popup lists again. An injection
that comes back with an error, or without what the fill script answers, is a
`fill_failed`, and one that reports another document than the listed one is
`origin_changed`: the popup is never given an answer without the fields it
reads.

**What stays open on Chromium.** The check is made on the first injection's
result, after it has run, and the injection that carries the values follows it.
In the time between the first injection's dispatch and the second's, the tab
can move on, and Chromium then delivers the values to the document that
replaced the listed one, in its extension's isolated world. The time isn't
short: a page that starts a navigation and then keeps its main thread busy
holds the first injection back until the navigation has replaced the document,
so the page sets how long the window is, and does so without knowing when the
user picks. Nothing is written there, because `fill.js` isn't in that world:
the injection's function throws, and the answer is `origin_changed` after the
values have arrived. The page's own scripts can't read the extension's world.
Firefox, which refuses the pinned injection, has no such window where it names
documents.

Chromium has `documentId` from version 106 and Firefox from 153. The
extension's minimum is Chromium 121 and Firefox 140, so on Firefox 140 to
152 the listing carries no document id and nothing is pinned. There the
background checks the page's origin first, in a script of its own, and
fills only if it is still the one listed. That narrows the time in which
the tab can move to another origin before the values arrive, and doesn't
close it.

### 5.5 Who may fill, and why there is no prompt

The browser socket answers only a requester on the desktop while the
display session is active and unlocked: `copy`'s gate
([`headless.md`](./headless.md) § 5), for the same reason, since a secret
must reach only the desk. Anything else is `no_display`, a `logins`
request included, so the popup says kpa can't fill here before it lists
anything. The host the browser starts runs in the browser's cgroup (on a Mac,
the browser's audit session, which is the login session), so a browser on the
desktop passes the gate. It finds the socket from the socket directory alone,
which needs nothing from the browser's environment.

The request is decoded first, so a malformed one, or one of another
version, is answered as such wherever it comes from; nothing is listed
either way. A `logins` or `fill` that decodes reads the gate when it
arrives, as `copy` does: a fill never waits on a prompt, so a screen that
locks after the check doesn't stop that fill, and the next request is
`no_display`. A `passkey_sign_in` that decodes reads it before anything
else, and nothing of a database is read for a requester it turns away
(§ 7.5). An `unlock` answers an unknown database, one that opts out
and one whose unlock is under way before it reads the gate, as `kpa
unlock` does, since a requester outside the desktop could read the config
for the same. Its gate comes once the unlock has its token (§ 5.6), and so
does the gate of the unlock a `passkey_sign_in` raises (§ 7.5).

A fill raises no prompt. Any process of the user can already `copy` any
secret of an unlocked database ([`threat-model.md`](./threat-model.md)
T-18), so a prompt would cost every fill a second step without keeping
anything from a process that skips the extension. What URL matching adds
is for the user's own clicks on the page's own list: a login goes only to a
page on the host its entry names, so a look-alike domain gets nothing.

A fill of an entry that a search found (`from_search: true`) skips the URL
rule and nothing else. The gate, `serve_logins`, a locked or changed
database, the recycle bin, the hide mark, the empty `fields` rule and
`field_empty` all hold. So a login can go to a page its entry doesn't name,
when the user picks it from a search of their own, by what they typed: the
claim that a login goes only to the hosts its entry names holds for a pick
from the page's list, and not for one from a search.

### 5.6 Unlocking from the popup

Picking `Unlock <database>` sends an `unlock` request. The popup shows a
waiting line, and the extension's background keeps the request open until
kpa answers, whether or not the popup is still there: the browser closes a
popup that loses the focus, as kpa's prompt may make it. A popup still open
when the unlock succeeds lists the logins again; one opened again lists
that database's matches.

kpa runs the unlock's four steps ([`design.md`](./design.md) § Unlocking)
with the fill's gate read after the unlock's token is taken, so a screen
lock either shows in that read and refuses with `no_display`, or cancels
the token and ends the prompt: no prompt is raised behind a locker. It
asks on screen only:
`Unlock database work to find a login for example.com?`. Its prompt data
is `{"v":1,"database":"work","site":"example.com"}`, `site` being the
page's host as a URL writes it (an IPv6 address in brackets), without
scheme, port or path, escaped as every string of the prompt data is. A
database that is unlocked already answers at once.

The prompt ends as any password prompt does: answered, after
`password_prompt_timeout`, or by a lock. It doesn't end when its requester leaves,
and no password prompt does (§ 7.5): kpa doesn't watch the connection of an
`unlock` (§ 7.3), so the popup closing, or the host's connection with it,
leaves the prompt up, and an answer still unlocks the database. `unlock_in_progress` comes before the gate,
as for `control`'s `unlock`. A prompt that nobody answered in time and one
a lock ended are `prompt_cancelled`, as one the user dismissed is. A
database that can't be opened for a reason other than its password (its
file or keyfile is missing or unreadable, not a database kpa reads or above
its limits, or the prompt couldn't be shown) is `unlock_failed`, with a
`detail` in words of kpa's own, never anything from inside the file: the
parser's text of a malformed file can carry bytes out of the decrypted
database, so such a file has no `detail`.

The unlock a passkey sign-in raises runs the same steps, with its own question
(§ 7.5). Its password prompt stays up when its requester leaves too, as this
one's does; only its Touch ID sheet, which takes no typing, ends with its
requester.

### 5.7 Activity, lock and the log

- A fill notifies the user once answered, unless the config turned `fill`
  notifications off (`docs/design.md` § Notifications): `Login filled`,
  and the fields, the entry's title and the database, as the log line says them,
  never the site. A fill never asks, so `when` doesn't apply to it. A passkey
  sign-in notifies too (`Passkey used`): the site, the database and how it
  was approved, never the account, unless the user approved it on screen and
  `when` is `"unasked"`.
- A fill counts as activity for its database once answered, as `copy`
  does. A `logins` request doesn't, so opening the popup on page after
  page keeps no database unlocked.
- kpa keeps nothing per fill, so a lock has nothing of the browser front
  end's to end but a password prompt and a confirm prompt (§ 7.5).
- A passkey sign-in counts as activity for its database when the user
  approved it on screen and it was signed: they answered the approval or
  picked an account. A sign-in that asked nothing doesn't (a site whose
  `confirm` is `"never"`, or `"once"` and approved already; § 8), nor does a
  refusal, a request handed back to the browser or an approval that wasn't
  answered: nothing that can reach the socket keeps a database unlocked
  without a person answering.
- A fill is logged at `info` as a copy is: the fields, the entry's title
  and the database (`filled username, password of "Shop" from "personal"`),
  the entry's uuid standing in for a protected title. The site isn't
  logged, since it would put the entry's URL in the log
  ([`design.md`](./design.md) § Secrets). `logins` is a read and isn't
  logged; an unlock is logged as every unlock is. A search is a read too:
  it isn't logged and isn't activity. A fill of a searched entry says so in
  its line (`filled password of "Shop" from "personal", found by search`),
  still without the site.
- A passkey sign-in that was signed is logged at `info`, and one refused at
  `warn`, each with the site's id, the databases and
  how it ended (`passkey sign-in signed: github.com in "personal", approved on
  screen`, or, where the site's `confirm` didn't ask, `passkey sign-in signed:
  github.com in "personal", not asked (confirm = "never")`). The databases are
  the one that signed, or all that were on offer, the unlocked ones and the
  locked ones, when none did; a refusal says how an
  unlock ended as the popup's failure is logged (`unlock timed out`, `unlock
  failed: WrongCredentials { db: "work" }`), or that the database held no
  passkey for the site once unlocked. The site is the one thing of a sign-in
  that is logged: it is the host the user asked to sign in to, the request's
  and not the entry's, and a request kpa hands back to the browser, a
  dismissed password prompt that was the first thing asked included, is logged
  at `debug` only and without it: a client is expected to send kpa the
  passkey requests of every site, and the log is no record of them. So is a
  request whose requester left (`passkey sign-in ended: its requester
  left`): no one refused it, and a requester leaving is routine. Never
  the account's name, the entry's title or a credential id. The unlock a
  sign-in raises is logged as every unlock is.
- A fill or an unlock that fails is a `warn` with its error and database,
  never the site, as a failed copy is. A request rejected as malformed or
  of another version is a `warn` too; `no_display` isn't logged.

### 5.8 The badge on the toolbar icon

The toolbar icon can show how many logins kpa has for the page in the tab,
when the page has a login form. It is off by default. The extension's
settings page, opened in a tab from the browser's extensions page, has a
switch for it, `Show the number of matching logins on the toolbar icon`,
with a note on what it allows, and a second for passkeys (§ 6.5). The badge
needs two things: the setting, a boolean `badge` in the extension's local
storage, and the extension's optional host permissions, `http://*/*` and
`https://*/*`, which passkeys share and which the user can allow or take back
in the browser's own settings as well. The badge runs while the setting is on
and the permissions are held, and the switch shows exactly that. A setting
that was never stored counts as on, so an install that held the permissions
before the setting was stored keeps its badge.

A click on a switch stores both settings, the badge's and passkeys', as the
page then shows them, and asks the browser for the permissions when it turns
its feature on, or gives them back when it turns it off and the other is off
too. The calls are made in the click's own turn, as browsers require for the
request, and the settings go first, so that the background, which hears of the
permissions from the browser, finds them stored when they are granted and
starts only what the user turned on. The browser shows its own prompt, and a
request the user declines puts the setting back to off. Taking the permissions
back in the browser's own settings stops the badge and passkeys, and allowing
them there starts the badge if its setting is on or was never stored, and
passkeys if theirs is on. The page sends the background nothing.

The background owns the content script. It registers `finder.js` and
`watch.js` for every `http` and `https` page at `document_idle`, and runs
them in the pages already open, while the badge runs: as the setting or
the permissions change, and as the extension starts or is installed. When
it doesn't (the setting is off, or the permissions were never granted,
were taken back, or are withheld by Firefox), it unregisters the script,
tells the copies in open pages to stop, and clears every tab's badge.
Changes are applied one at a time.

**The content script** (`watch.js`, run after `finder.js`, which does the
looking) runs in the page's top frame, in the extension's isolated world.
It reports whether any form of the page has a field a pick would fill (a
login form, the current password of a change-password form, a username
page or a code page, never a sign-up, search or newsletter form),
whichever field the user has focused. It changes nothing in the page: no
highlight, attribute, node, event or request, and what it holds is out of
the page's reach. It looks when the page is idle and again after changes
(nodes added or removed, and a `class`, `style`, `hidden` or `open`
attribute changed), a look following the first change of a burst by 500 ms
and, on a page where looks are slow, by as long as keeps them to about 5%
of the time. A frame of the page's own origin that finishes loading counts
as a change. Its limits:

- Changes inside a shadow root or a frame aren't observed after the page
  loads; the page is looked at again when something outside them changes.
- A field below the fold doesn't count, as in § 5.2, so a form scrolled
  out of view at the time of a look gives no badge until the next look.
- On a page that changes constantly the badge follows within a second or
  so.

It sends the background `{type: 'refresh-badge'}`, with nothing else, when
its answer changes, and, while the answer is yes, when the tab is shown,
the window gets the focus back or the browser restores the page from its
back/forward cache.

**The badge.** On a `refresh-badge` the background asks the tab's content
script whether its page has a login form, and only if it does asks kpa for
the `logins` of the tab's origin, read from the browser. The badge is the
count (`99+` over 99), in dark text on the orange that is the middle light
of a password field's halo (§ 5.3), set for that tab. There is none for
zero matches, for locked databases, which add nothing and raise no prompt,
for `no_display` or for any other error. When kpa has answered, the origin
and the form are checked again, so a page that moved on gets no badge. A
successful `unlock` from the popup refreshes the tab's badge, and the
browser resets a tab's badge when the tab navigates. The background has no
`tabs.onUpdated` or `tabs.onActivated` listener, which would wake it on
every navigation and tab switch of a user who never turned the badge on.

**Who may refresh it.** The background accepts `refresh-badge` only from
this extension's content script in the top frame of a tab showing an
`http` or `https` page, and only while the badge runs. It carries nothing
the background trusts: the origin comes from the browser. A message from a
sub-frame, another extension or a page of this extension, or one that
comes while the badge doesn't run, is ignored and never reaches kpa. A
hostile page can still make the extension ask kpa about the page's own
origin, at most about twice a second, by adding and removing a login form.
The answer goes to the badge, never to the page, and the page can't read
the badge.

## 6. The extension

### 6.1 What runs where

An extension is several parts, each run by the browser in a place of its
own, which talk to each other by messages:

```
toolbar button
or shortcut ────▶ popup
                    │ extension messages
                  background ─── scripting.executeScript ──▶ find and fill scripts
                    │ native messaging: stdin and stdout     (in the tab's page,
                  kpa-browser-host                            isolated world)
                    │ kpa/browser, in the socket directory
                  kpa serve: frontends::browser
```

- **The popup** is the small window the browser opens under the
  extension's toolbar button: a page of the extension's own, drawn by the
  browser over the tab and out of the page's reach. It lists the logins
  and takes the pick, and the browser closes it as soon as it loses the
  focus.
- **The background** is the extension's script with no window (a service
  worker in Chromium, an event page in Firefox), which the browser starts
  when the popup sends it a message and stops once it is idle. It is the
  one part that talks to kpa: it reads the tab's origin from the browser,
  opens a native messaging connection for each request, which starts the
  host, and closes it once answered. It also injects the scripts. A
  request outlives the popup there, as an unlock must once kpa's prompt
  takes the focus. It answers only the popup: a message that comes from a
  tab, or from any page of the extension other than `popup.html`, is
  ignored, so a script in a web page can't ask. It also asks kpa for the
  popup's searches and, for a user who has turned on the badge, registers
  the content script and sets the icon's badge (§ 5.8). For a user who has
  turned on passkeys it also registers the page script and the relay, takes
  the relay's connections and asks kpa for their sign-ins, in
  `passkey-background.js` (§ 6.5).
- **The find and fill scripts** run in the page the tab shows, in the
  extension's isolated world: they see and change the page's document,
  its fields included, but their JavaScript is apart from the page's, so
  the page's scripts can't see or call them, or read the values the fill
  script is handed before it writes them. Both share the page's isolated
  world, so the fill script finds the fields the find script found. They
  are injected into the tab's top frame and reach the frames of the same
  origin through the page's document; they aren't injected into every
  frame, since Chromium fails the whole injection when one frame is of an
  origin the extension can't reach.
- **The content script** (`watch.js`) exists only for a user who has
  turned on the badge: the background registers it for every `http` and
  `https` page, and it runs in the page's top frame, in the extension's
  isolated world, apart from the page's scripts as the others are. It reads
  the page and changes nothing in it (§ 5.8).
- **The page script and the relay** (`passkey-page.js`, `passkey-relay.js`)
  exist only for a user who has turned on passkeys: the background registers
  them for the pages kpa serves, in every frame, and the page script runs in
  the page's own world, where it replaces `navigator.credentials.get` before
  the page's scripts run (§ 6.5).
- **The settings page** (`options.html`, `options.js`) is a page of the
  extension's own, opened in a tab. It has two switches, the badge's and
  passkeys' (§ 5.8, § 6.5).
- **`kpa-browser-host`** is the native messaging host: the program the
  browser starts for the extension and talks to over its stdin and
  stdout, which relays each request to the browser socket (§ 7).

One fill, from end to end:

1. The user presses the shortcut or clicks the toolbar button. The
   browser opens the popup and grants the extension the tab (§ 6.2).
2. The popup asks the background for the tab's logins. The background
   reads the tab's URL from the browser, sends kpa a `logins` request for
   its origin, and the popup lists what kpa answers.
3. If kpa matched a login, the background injects the find script, which
   highlights the fields it finds (§ 5.2, § 5.3) and returns their kinds
   and the document it ran in. The popup says what each login fills. For
   a page kpa had no login for, the background injects it when a search
   finds an entry.
4. The user picks a login. The background reads the tab's origin again,
   sends kpa a `fill` request for that entry and those kinds, and injects
   the fill script into that document with kpa's answer, which writes each
   value into its field (§ 5.4). The popup closes once every value is
   written.

The extension stores no cache and no logins. It stores two settings, the
badge's (§ 5.8) and passkeys' (§ 6.5), booleans in the browser's local
storage, which the browser keeps on disk in the profile. It keeps one other
thing, for five minutes and in memory: the pick of § 5.4.

### 6.2 Permissions

`activeTab`, `scripting`, `nativeMessaging` and `storage` (for § 5.4's
pick and § 5.8's setting), and no host permission granted. `activeTab`
grants the tab the user opened the popup on, by the toolbar button or the
shortcut: the page it shows and that page's frames of the same origin,
until the tab moves to another page. Frames of another origin would need
a host permission for each site, which kpa doesn't ask for. Of these, only
`nativeMessaging` shows a warning when installing.

The manifest also declares `optional_host_permissions` for `http://*/*`
and `https://*/*`, which the extension never asks for by itself: only the
settings page's switches do, as the answer to the user's click, and the
user can take them back there or in the browser's own settings. With them,
and the badge's setting on, the background registers a content script
(§ 5.8), and with passkeys' setting on two (§ 6.5); the shipped manifest
declares none, and has no `host_permissions`.

The extension has no declared content script, no web-accessible resource
and no `externally_connectable` key, so no page can reach it or find it
before the popup is opened on its tab, unless the user has turned on the
badge or passkeys. The badge's content script runs in every `http` and
`https` page, changes nothing in it, and gives the page nothing to see
(§ 5.8). Passkeys' scripts run in the `https` pages and the `http` pages of
`localhost` names, and a page can tell they are there (§ 6.5).

### 6.3 Browser versions

Chromium 121 and Firefox 140. Chromium 121 is the first in which every
asynchronous extension API returns a promise, as Firefox's do, so one
script calls the same `chrome.*` APIs in both. Firefox 140 is the
first to show an extension's data collection declaration
(`data_collection_permissions`, declared as none), which
addons.mozilla.org asks of every new extension. The manifest gives Firefox
for Android a minimum of 142, where that declaration begins. Firefox for
Android has no native messaging, so kpa doesn't run there, and the key only
keeps addons.mozilla.org's validator from reading the desktop minimum as
Android's.

A fill's pinning to one document needs `documentId`, which Chromium has
from 106 and Firefox from 153 (§ 5.4). Firefox refuses an injection pinned to
a document the tab has replaced. Chromium refuses one after a reload and after
a navigation to the same URL, and delivers it to the replacing document after a
navigation to another origin or another page, and after history back or
forward, so there the fill compares the document its first injection reports
with the listed one before it sends the values, and a page can still move the
tab between that injection and the next (§ 5.4). On Firefox 140 to 152 a fill
checks the page's origin before it writes, and the window between the check and
the write stays open.

Passkeys use content scripts registered at run time in the page's own world,
and host permissions asked for at run time, both from Chromium 102 and Firefox
128, which the minimums above cover.

### 6.4 The code

One source tree serves both browsers: the same scripts and popup, calling
APIs both browsers have. Only the manifest differs, in the keys one
browser reads and the other warns about. Chromium's names the background
as a service worker and carries the `key` that fixes its id and its oldest
version; Firefox's names the background's scripts and carries
`browser_specific_settings` (its id, its oldest version, Android's oldest
version and its data collection, none). The background is two files that share
one scope, `background.js` and `passkey-background.js`, which has passkeys'
side: Firefox's manifest lists both, and Chromium's service worker has only
`background.js`, which loads the second with `importScripts`, which Firefox's
page doesn't have. `extension/manifest.json` holds the rest: the
permissions, the optional host permissions, the icons, the toolbar action
that opens `popup.html`, the settings page (`options_ui`, opened in a tab),
and the `_execute_action` command that suggests the shortcuts `Alt+Shift+K` and, on a Mac, `Command+Shift+K`.
Packaging adds each browser's keys and the version, which is kpa's
(§ 9.2), so `extension/` itself can't be loaded unpacked; the built trees
can.

The icons are kpa's padlock, as PNGs of 16, 32, 48 and 128 pixels, drawn
by the script that draws the tray's and the README's icons, but cropped
tighter than the tray's: the locked icon alone, on grids of their own at 16
and 32 pixels, with the body as wide as the square and no room above the
shackle for the raised one, and the master cropped to the icon's box at 48
and 128 (`assets/icon/colour/extension*.svg`). The popup's header shows the
48 pixel one at 20 pixels.

Plain JavaScript, with no libraries, no bundler and no minification: what
is reviewed is what ships, and a Firefox package needs no source archive
to be signed.

### 6.5 Signing in with passkeys

A site's "sign in with a passkey" button calls `navigator.credentials.get`
from the site's own scripts, often as its page loads, so only a script of the
extension's that is in the page before them can take the request. That is why
passkeys, unlike filling, run in every page the user allows them in (§ 3). With
them on, the extension hands such a request to kpa as a `passkey_sign_in`
(§ 7.5) and gives the page the assertion kpa signs. A request kpa doesn't
answer goes to the browser's own `get`, so hardware keys, phones and the
browser's own passkeys work as they did.

A login page can also ask for a passkey without being clicked: a conditional
`get` (`mediation: "conditional"`), made as the page loads, which waits until a
passkey is picked. Browsers answer it with passkey autofill, their own passkeys
listed under the username field. kpa answers such a request, a page that waits,
only for a site that has `autofill` on, by its database's `autofill_passkeys` or
its own `[[database.passkey]]` (§ 8), with the
prompt `confirm` says.

```
page ──── navigator.credentials.get ────▶ page script   (the page's world)
                                              │ DOM events
                                           relay         (the extension's world)
                                              │ one connection for each request
                                           background
                                              │ native messaging
                                           kpa-browser-host
                                              │ kpa/browser, in the socket directory
                                           kpa serve: frontends::browser
```

- **Turning them on.** The settings page's second switch, `Sign in with
  passkeys from kpa`, is off by default. Passkeys run while the setting
  `passkeys`, a boolean in the extension's local storage, is on and the
  extension holds the optional host permissions, which they share with the
  badge (§ 5.8). A setting that was never stored is off, so an install that
  holds the permissions for the badge has no passkeys until the user turns them
  on. The switch shows exactly what runs. What a click stores and asks for, the
  permissions that go back only once both switches are off, and what taking or
  granting them in the browser's own settings does, are § 5.8's.
- **The scripts.** While passkeys run, the background keeps the page script and
  the relay registered, at `document_start`, in every frame of every `https`
  page and of every `http` page of `localhost` and the names under it, which
  browsers treat as secure without TLS. It brings the registration in line as
  it does the badge's, when a setting or the permissions change and when the
  extension starts, is installed or is updated. Turning passkeys off unregisters
  the scripts and tells the relays in open pages to stop, so that their pages'
  requests are the browser's from then on. A page that was open when passkeys
  were turned on has the scripts at its next load, since the page script has to
  be there before the page's own. The scripts run while the browser reports the
  extension's two wildcard permissions as held. Where the user narrows the
  extension's access in the browser, to some sites or to a click, what the
  browser then reports decides: if it no longer says they are held, passkeys and
  the badge stop, and every request is the browser's; if it still does, the
  scripts run where the browser lets them, and the other sites' requests stay
  the browser's.
- **The page script** (`passkey-page.js`) replaces `get` on the browser's
  `CredentialsContainer`, keeps the original and calls it for every request kpa
  doesn't take. It reads the page's options, which only the page's world can,
  and makes the credential the page is given. It keeps its own copy of the
  functions that carry a request (events, timers, JSON, promises, the buffer and
  signal accessors), but not of every built-in it touches. What a page does to
  the built-ins after it can break the page's own sign-in and nothing more: the
  origin never travels through the page's world, and what keeps a request from
  signing for another document is decided in worlds the page can't reach, by
  the relay, the background and kpa.
- **The relay** (`passkey-relay.js`) decides whether a document may ask at all,
  opens one connection to the background for each request and holds it until the
  answer comes, so that a page that ends its request ends it everywhere. It
  holds one request at a time, a site's button's taking the place of a waiting
  one. It passes on the challenge, the credential ids
  and the site's id, in at most 48 KiB of them, and takes from kpa's answer the
  assertion's five values or a refusal, and nothing else. It takes a request
  only from a document the browser's own `get` would serve: a secure context,
  whose own origin is the URL's (a sandboxed document's is opaque, whatever its
  URL says), with no window of another origin above it, and whose permissions
  policy, where the browser has one (`document.permissionsPolicy`, or the
  older name `document.featurePolicy`), allows `publickey-credentials-get`.
  Firefox has neither and doesn't refuse its own `get` for that policy, so a
  page of Firefox that turns it off is served. It decides in its own world
  because the page can't reach it.
- **The events.** The page script and the relay talk through events on the
  window, with JSON text as their data, which the page can see and send. That
  gives it nothing it couldn't have by calling `get` itself: the origin never
  travels that way, no account name crosses it, and the relay checks what comes
  as it checks what the page script sends.

Which calls the page script takes:

| Call | What the page script does |
| --- | --- |
| `navigator.credentials.get` with `publicKey` and no other kind of credential, `mediation` absent, `optional` or `required` | Asks kpa through the relay |
| `get` with `publicKey` and `mediation: "conditional"` (a page that waits for a passkey), and no other kind of credential | The browser's own `get`, made by the script with the page's options, and kpa is offered the same request through the relay, a task later and once the page is in front. The page gets the first of the two answers |
| `get` with `mediation: "silent"` or one the script doesn't know, without `publicKey`, with a password or a federated credential, or called on anything but `navigator.credentials` | The browser's own, with the receiver and the arguments the page gave |
| `get` with options in a shape the browser reads some other way: a challenge or an id that isn't a buffer, a site's id that isn't text, a timeout that isn't a number, an allowed credential of another type, a signal that isn't one, or more than a request to kpa can carry | The browser's own, which refuses or serves them by its rules |
| `get` with an extension input kpa has no output for: any but `uvm`, `credProps` and `appid` (`prf`, `largeBlob`, `credBlob`, `getCredBlob`, `hmacGetSecret` and `devicePubKey` among them) | The browser's own: a site that needs the output gets it from the browser's authenticators |
| A call from a document the relay doesn't take: one whose origin is opaque, a frame with a frame of another origin above it, one whose permissions policy turns passkeys off where the browser has it, one that isn't a secure context | The relay takes nothing, and the page script calls the browser's own at once |
| `navigator.credentials.create` and `store`, and everything of `PublicKeyCredential` | Not replaced |

A page that isn't a secure context has no `navigator.credentials`, and the
script replaces nothing there.

- **What the request carries.** The challenge and each credential id the site
  accepts, as base64url, and the site's id (`rpId`) exactly as the page wrote
  it: kpa compares it byte for byte with the origin's host, so the extension
  never rewrites it. A page that wrote none is signing in for its own host, which
  the background names. `userVerification`, `extensions`, `hints` and the rest of
  the options are not sent: kpa sets user presence and user verification on every
  sign-in.
- **Extensions.** kpa gives no extension output of its own. `uvm` and `credProps`
  are ignored, since a site reads their outputs if they are there. A site that
  sends `appid` to keep its old U2F keys working is answered `appid: false` in
  `getClientExtensionResults()`, which tells it the authenticator data carries
  the hash of the site's id, as kpa signs it (WebAuthn § 10.1: the output is
  `true` only if the app id was used). Any other input is one kpa can't answer,
  and the request is the browser's. `getClientExtensionResults()` is `{}` or
  `{appid: false}`.
- **The origin.** The background reads the frame's origin from the URL the
  browser gives for the sender of the relay's connection, and the top-level
  page's from the tab. The page can write neither. A frame of another origin than
  the tab's is answered `site_mismatch` without asking kpa, as kpa would. The rest
  of the origin rules, and the site's id against the origin, are kpa's (§ 7.5).
- **Who may ask.** The background takes a connection only from this extension's
  relay, named `passkey`, in a frame of a tab showing an `http` or `https` page,
  and only while passkeys run. It drops any other with no answer, so a page of
  the extension's or another extension can't ask. A message that isn't a sign-in
  in the relay's form is `malformed_request`, and a tab that shows another kind
  of page is `unsupported_page`. Listing logins, searching, filling and
  unlocking stay the popup's, so a page can't reach them.
- **What the page gets.** An assertion becomes the `PublicKeyCredential` a
  browser gives: an object with the prototypes of `PublicKeyCredential` and
  `AuthenticatorAssertionResponse`, whose `id` and `rawId` are the credential's,
  `type` is `public-key`, `authenticatorAttachment` is `platform`, and `response`
  has `clientDataJSON`, `authenticatorData`, `signature` and `userHandle` (`null`
  when the passkey has none) as `ArrayBuffer`s. It has `toJSON()` too. A
  `refused` (a deny, a prompt that timed out or couldn't run, an unlock that
  didn't happen, a lock first) is a
  `NotAllowedError`, the error WebAuthn gives when the user declines. Every other
  answer hands the request to the browser's own `get`, with the options the page
  gave: kpa had no passkey for the site, couldn't serve this request, couldn't
  be reached, speaks another version of the protocol, the user chose `Use
  another authenticator` or dismissed the password prompt that was the first
  thing kpa asked, or the tab was over its bound. If the page had the
  focus when it asked, the page script first waits for it to come back, for five
  seconds at most: Firefox refuses a WebAuthn call from a page without it, and
  kpa's prompt has just had it. A page that hadn't it is left to the browser at
  once, which says what it thinks. A page that waits gets the assertion in the
  same form, and nothing else of kpa's answer.
- **Ending a request.** The page's `signal` ends it, with the signal's reason
  as the error, an `AbortError` by default. The page's `timeout`, kept between
  10 seconds and 10 minutes as browsers keep it, ends it with `NotAllowedError`.
  Either tells the relay, which closes its connection; the background closes the
  native messaging connection, the host closes its connection to the browser
  socket, and kpa ends the prompt (§ 7.2, § 7.3). The same happens when the
  page is navigated away from, which the relay hears as `pagehide`, since a
  page the browser keeps for its Back button never closes its connection by
  going; a page that is restored finds its request a `NotAllowedError`. It
  happens when the tab closes too, so a prompt never outlives its page, and the
  tab's next page can ask. Once the browser's own `get` has the request, the
  signal and the timeout are its own. For a page that waits, the page's `signal`
  is forwarded to the browser's own request, and the page's promise rejects with
  its reason.
- **One request per tab at a time.** Each request starts the host and asks kpa,
  and a page can call `get` as fast as it likes. The background has one passkey
  request of a tab at kpa at a time, and starts the next no sooner than 500 ms
  after the one before it started, holding it until then, as for the badge
  (§ 5.8). A request that comes while another of its tab is held or at kpa is
  answered `busy` at once, and the page script hands it to the browser. A relay
  holds one request at a time too, so a second request of a page is the
  browser's at once, except that a request of a site's button takes the place of
  one that waits.
- **A page that waits.** The page script calls the browser's own `get` for it at
  once, as the page asked, with its own `AbortSignal` in place of the page's,
  which the page's `signal` ends. The page's promise follows that request, the
  credential or the error the browser gives, until kpa answers with an
  assertion: the promise then resolves with it and the script ends the browser's
  request through its signal. The page's `timeout` is not used, since neither
  browser uses it for a request that waits. kpa is offered the request a task
  after the browser's own `get`, and only if it hasn't ended by then. A page
  that makes a second request without ending the first is answered for the one
  the browser keeps: Firefox aborts the first, which ends it, and kpa's prompt
  for it if it is up, before the second is offered; Chromium refuses the second,
  and the relay, which takes one request at a time, doesn't take it over the
  first. The relay holds kpa's side of the request until its document is in
  front, which is that `document.visibilityState` is `visible` and
  `document.hasFocus()` is true, read in the extension's world, where the
  page's own overrides don't reach, at the request and at each
  `visibilitychange` and `focus` the browser sends. Once the request is sent,
  kpa's own prompt takes the focus and nothing watches it again. A document is
  answered one waiting request: once kpa has answered one, whatever the answer,
  the relay sends no more, so a `Deny` isn't asked again until the page is
  loaded again. A request that ends before kpa answers, whether the page ends
  it, the browser aborts it or the page goes, leaves the turn to the next, and
  so does a reply that says kpa wasn't asked or couldn't be reached: `busy`,
  `unsupported_page`, `host_unavailable` and `daemon_unreachable`. A request of
  the site's button, while a waiting one is held or at kpa, ends the
  waiting one at the relay (and kpa's prompt for it) and takes its place. The
  page is told nothing of kpa's answer but an assertion: a `Deny`, a prompt
  nobody answered, no passkey, a site without `autofill`, a busy tab and a host
  that can't be reached all leave the page with the browser's own request, as if
  kpa weren't there. The extension doesn't change
  `PublicKeyCredential.isConditionalMediationAvailable()` or
  `getClientCapabilities()`: a page in a browser that says conditional requests
  aren't available never asks.

## 7. The host and the browser socket

### 7.1 Starting the host

The browser starts the program a host manifest names, only for the
extension the manifest allows (§ 9.1), with arguments of its own: the
extension's origin in Chromium, the manifest's path and the extension's
id in Firefox. A manifest can't add arguments of its own, so the host
can't be a `kpa` subcommand, whose parser would refuse the browser's. It
is a second binary of kpa's one Cargo package, `kpa-browser-host`:
`crates/kpa/src/bin/kpa-browser-host.rs` beside `crates/kpa/src/main.rs`, both built on the
`kpa` library, so one build and one package carry both. It takes no
arguments of its own and ignores the browser's, since any process of the
user could start it with any.

Like every kpa process, it forbids its own core dumps before anything
else. It exits when the browser closes its stdin.

### 7.2 Relaying

Native messaging frames are a 32-bit length in the machine's byte order
and that many bytes of UTF-8 JSON. The host relays without reading the
JSON:

- each frame from the browser goes as one line on a new connection to the
  browser socket, and the line kpa answers goes back as one frame. Frames
  are answered in the order they arrive, one at a time;
- a frame over 64 KiB, the socket's request cap, is read and dropped, so
  that the frames after it are still read at their boundaries, and is
  answered `malformed_request` without a connection. A frame of exactly
  64 KiB is relayed, and the socket refuses it, since a line must stay
  under its cap;
- with no socket to connect to, or if talking to it fails after connecting
  (a write that fails, a daemon that closes without answering), the host
  answers itself, with `daemon_unreachable`, so the extension can tell a
  missing daemon from a missing host;
- right after connecting, before it writes anything, it checks that the
  socket's peer is its own uid, as the CLI does for the control socket, and
  answers `daemon_unreachable` where it is another uid or the kernel can't
  say, so a listener of another user at that path is sent no request;
- while it waits for kpa's answer, which for an `unlock` or a passkey
  sign-in lasts as long as the user takes, it watches its stdin for the
  browser closing it, as the browser does when the extension closes the
  native messaging connection, which the extension does once it has the
  answer or when it gives the request up, so a hang-up before the answer is
  the second. The host then closes its connection to the browser socket,
  writes nothing and exits, which is how kpa learns that the requester left
  (§ 7.3). Nothing is read from stdin for this: only its
  hang-up ends the wait, so a frame sent ahead is still read, in its turn,
  once the answer is back. A host driven by hand whose stdin closes right
  after its frame (`printf frame | kpa-browser-host`) exits without an
  answer, however quick kpa is, since it is the browser having hung up: a
  tool that drives the host keeps stdin open until it has the answer;
- an answer over 1 MiB, the most a browser takes from a host, is replaced
  by `too_large`;
- an answer is read into one buffer that never grows, so no reallocation
  frees a copy of it unwiped. The buffer is zeroized after each frame and
  when it is dropped. The host reads and writes the raw stdin and stdout
  descriptors, not buffered handles, which would keep copies of what
  passes through them.

### 7.3 The socket

`$XDG_RUNTIME_DIR/kpa/browser` (on a Mac
`~/Library/Application Support/kpa/browser`), bound and checked like the
control socket ([`protocol.md`](./protocol.md) § Connections): mode 0600, only the
daemon's uid, line-delimited JSON, one request and one response per
connection, a request line capped at 64 KiB, 5 seconds in all to send it
and to take the answer, and a cap on concurrent connections. The
`transport` subsystem serves both sockets. A request that comes with a
file descriptor is `malformed_request`: the host passes none.

A handler can ask whether its requester has left, which is the requester
closing the connection, or its end for writing: a connection carries one
request, so nothing more is expected from it. Only a `passkey_sign_in`
asks, and it ends its confirm prompts then, and the Touch ID sheet of its
unlock, but not the unlock's password prompt once that is up (§ 7.5). The
others don't ask, so a requester that closes its connection ends none of
them: an `unlock`'s prompt outlives its requester, and an answer still
unlocks the database. A
requester kpa can't watch, for want of a descriptor or a thread, counts as
having left: a `passkey_sign_in` that would raise a prompt is refused with no
prompt, and a `warn` says why. One that raises none (a site whose `confirm`
doesn't ask, § 7.5 step 5) doesn't watch its requester, since there is no
prompt to end: it is signed for a requester that has left, whose answer goes
nowhere. So a `passkey_sign_in` driven by hand through a tool that closes
its end for writing at the end of its input (`socat` reading from a pipe)
is refused at once: the tool has to keep its input open until it has the
answer.

Its path is fixed (`frontends::browser::socket_path`), so the host finds it
with no config. It exists when a database serves logins or passkeys, so
unless every database sets `serve_logins = false` and none sets
`serve_passkeys = true`, and failing to bind it stops `kpa serve`, as the
agent's socket does. With no socket directory (no absolute `$XDG_RUNTIME_DIR`
on Linux, no usable `$HOME` on a Mac), where the host looks, `kpa serve`
starts without it: headless setups run that way. The
opening lines of `kpa serve` give the socket's path or say why there is
none.

It is a socket and a front end of its own, not more `control` ops, for two
reasons:

- **It is all the extension can reach.** The host relays without reading (§
  7.2), so whatever the socket answers, the extension can ask: on the browser
  socket, a site's logins, a search, a fill, an unlock and a passkey sign-in,
  which kpa signs only once the user has approved it on screen, or the site's
  `confirm` doesn't ask for that (§ 7.5). A search
  answers at most 20 entries of the unlocked databases that serve logins for a
  typed query, with what the popup shows of each: no title or username the user
  marked protected, no URL of theirs but its host when it matches the page, and
  no database that opts out. On `control` it could also ask for `list`, every
  entry's title and username, those of databases that opt out included, and
  `ssh_approve`. The extension can't open a socket itself, so what this socket
  speaks bounds what the extension can do, even one a page has taken over. On
  one socket the daemon couldn't bound it, since kpa can't tell the host's
  connections from the CLI's ([`threat-model.md`](./threat-model.md) NG-1).
- **It has a version of its own.** `control` refuses a request of another
  version ([`protocol.md`](./protocol.md) § Version), which suits a CLI
  installed with its daemon. The extension updates apart from kpa
  (§ 9.2), in a browser that stays open for days, so on `control` every
  change to that protocol would stop filling until the extension caught
  up.

### 7.4 The protocol

Every request carries `v` and `op`, and every answer `v` and `ok`, as on
the control socket.

| Request | Carries | Answer |
| --- | --- | --- |
| `logins` | `origin` | `logins`: per match its `db`, `uuid`, `title` and `username` (each left out when protected or empty), `has`, which of `username`, `password` and `totp` it has, and `icon`; `locked`: the locked databases that serve logins; `icons` |
| `search` | `origin`, `query`: at most 256 bytes | `results`: at most 20, each with a login's `db`, `uuid`, `title`, `username`, `has` and `icon`, the `host` of its URL (left out when there is none to show) and `matches_origin`; `icons` |
| `fill` | `origin`, `db`, `uuid`, `fields`: some of `username`, `password`, `totp`, and `from_search`, false unless given | `values`: each asked field's value, `totp` being the current code |
| `unlock` | `origin`, `db` | once the database is unlocked; a database that is unlocked already answers at once |
| `passkey_sign_in` | `origin`, `top_origin`, `site`, `allow`, `challenge`, `waiting`, false unless given | `credential_id`, `client_data`, `authenticator_data`, `signature`, `user_handle`, each base64url without padding |

An `op` this build doesn't know, a field that is missing or of the wrong
kind, and an origin that isn't one (§ 4.1), is `malformed_request`. A field
this build doesn't know is ignored. A `fill` for no field is
`malformed_request`: an answered fill counts as activity, and one that fills
nothing would keep a database unlocked for nothing. A field named twice in
`fields` is answered once.

A `search` looks through the unlocked databases that serve logins, and
finds an entry under the conditions `logins` offers it under, except its
URL (§ 4.4). A locked database is neither searched nor listed: `logins`
offers to unlock it. The query is split on whitespace, and each word must
be somewhere in the entry's title, username or URLs (`URL` and
`KP2A_URL*`), without regard to case; a query with no word finds nothing.
What the user marked protected, a title, a username or a URL, is not
searched, and a protected title or username is not shown. The matches for
the page come first, in § 4.5's order, and then the others by title, with
the databases' order breaking ties; the first 20 are answered.
`matches_origin` says whether one of the entry's URLs matches the page, a
protected one included. The `host` is that of the URL that matches the
page, a protected one included, else of the first URL that isn't
protected. A search is a read: it counts as no activity. The gate is
`logins`'s.

**Icons.** An entry's `icon` in a `logins` or `search` answer is `{"standard": n}`
or `{"custom": "<id>"}`, under the rules of `list`'s (`protocol.md` § Icons,
decided by `crates/kpa/src/icons/`): left out for no icon, for the default key, for a
protected title or URL, a protected URL that matched the page included, and
for an image kpa doesn't serve. The answer's `icons` is one map for all its
entries, by id, of the custom images they name, each `{"mime": "image/png",
"data": "<base64>"}`, so entries that share an icon send its bytes once. It
is left out when empty:

```
{"v":3,"ok":true,"logins":[{"db":"personal","uuid":"…","title":"Shop","has":["password"],
  "icon":{"custom":"3f2b9c1e-6a47-4d0e-8b15-7c9e2a4d5f60"}}],"locked":[],
 "icons":{"3f2b9c1e-6a47-4d0e-8b15-7c9e2a4d5f60":{"mime":"image/png","data":"iVBORw0KGgo…"}}}
```

An answer carries at most 256 KiB of base64 icon data, so that it stays
under the 1 MiB the host passes (§ 7.2): `too_large` would drop the whole
list. Images are added in the order the entries are answered, and one that
doesn't fit is left out of the map, with the `icon` of the entries that name
it: they are listed without one. It is never an error. Each row's image is measured as the rows are read, the budget is spent on
those measurements, and then each database is opened once more to read and
encode the images that are in the answer, once each: a database's file is
checked twice at most per answer, however many rows have an icon. Two databases that give
one id different images keep the first. `fill`, `unlock` and
`passkey_sign_in` list nothing and carry no icon. An older extension ignores
these fields, and the protocol's `v` stays 3: a newer extension with an older
kpa sees no icons.

**`passkey_sign_in`** signs a page in to a site with a passkey a database
holds (§ 7.5). Its answer is serialized into a zeroizing buffer, like
`fill`'s, in two passes: one to measure it, one to write it. The credential
id and the user handle in it are held in zeroizing buffers, and the
base64url text of each is made twice, once in each pass, each time in a
zeroizing buffer sized to it, with no other copy of the text on the heap or
the stack, and they are never shown by `Debug`.

`fill` checks again that the entry is offered for the origin (§ 4.4), with
the rule `logins` uses, or, with `from_search`, that it can be filled at
all. A field the entry lacks, or a seed that makes no
code, fails the whole fill with `field_empty`, and none of the others is
answered. Its answer is serialized into a zeroizing buffer of exactly its
size, as the control socket's are, and its values are held in zeroizing
buffers and never shown by `Debug`. A database whose file changed since its
unlock is locked by the read, as everywhere ([`design.md`](./design.md)
§ Files and freshness): `logins` lists it under `locked`, and `fill`
answers `stale`.

An error answer carries `error`, usually the `db` it is about, and
sometimes a `detail` for a person, never made from a request's content or
from a database file's. The codes are `protocol.md`'s where it has them:

| `error` | When |
| --- | --- |
| `version_mismatch` | the request's `v` isn't kpa's; the answer carries kpa's `v` |
| `malformed_request` | not a request the socket knows (above, a query over 256 bytes included), a request with a file descriptor, a line over the cap, or, from the host, a frame over it |
| `no_display` | the gate (§ 5.5); names no database |
| `unknown_db` | the database isn't configured, or sets `serve_logins = false` |
| `locked`, `stale` | the database is locked, or its file changed since its unlock and it is locked now |
| `not_found` | no such entry in the database, or it isn't offered for the origin: another origin or scheme, the recycle bin, hidden, nothing to fill; for a `passkey_sign_in`, no passkey that answers it, in an unlocked database or in what kpa kept of a locked one (§ 7.5), which names no database; for one with `waiting`, none in a database that has `autofill` on for the site (§ 8) |
| `field_empty` | `fill` names a field the entry lacks, or a seed that makes no code |
| `unlock_in_progress` | another unlock of the database is asking for the password |
| `prompt_cancelled` | the unlock's prompt ended without a password: dismissed, unanswered in time, or ended by a lock |
| `wrong_credentials` | the password or keyfile doesn't open the database |
| `unlock_failed` | the database can't be opened for another reason (§ 5.6) |
| `site_mismatch` | a `passkey_sign_in` kpa doesn't serve: the site, the origin or the frame isn't one it signs for (§ 7.5); names no database |
| `another_authenticator` | the user chose `Use another authenticator` in the confirm prompt, or dismissed the password prompt that was the first thing asked (§ 7.5) |
| `refused` | kpa won't sign a `passkey_sign_in`: the approval was denied, cancelled, unanswered in time or couldn't be asked, an unlock didn't happen (it timed out, failed or was ended by a lock, or was dismissed after the user picked it from a choice; the lone password prompt dismissed is `another_authenticator`), the database held no passkey for the site once unlocked, the requester left or couldn't be watched (§ 7.3), or a lock came in before the signature (§ 7.5) |
| `too_large` | the host's: an answer over the 1 MiB a browser takes (§ 7.2) |
| `daemon_unreachable` | the host's: nothing answered on the browser socket (§ 7.2) |

**The version.** `v` is this protocol's own, a number that changes when a
request or an answer does: kpa speaks 3. The extension
and kpa update separately, so a request with another `v` is answered with
the one kpa speaks, whatever else it holds, and the popup says which side
to update. A request of another version is told so even when its `op` is
one this build doesn't know.

**What the background adds.** The popup talks to the background in the same
shape: `{v, ok: true, …}` or `{v, ok: false, error, detail?}`. A `logins`
answer says which `origin` it is for and, when there is a match, carries
`page`, what the find script found (`{signup, fields}`, null if the script
couldn't run, which the background logs as a warning in the extension's
console, as it does a script that ended without an answer) and the
`documentId` it ran in, and `previous: {db, uuid}`
when the tab's last pick wrote a username and nothing more, less than five
minutes ago, and kpa lists that entry for this page (§ 5.4). A `fill` answer is
`{written, left}`: the kinds written and those left alone with the reason,
never a value. A `search` answer is kpa's; when the popup asks the
background to look at the page (`lookAtPage`) and the search found
something, it also carries `page` and `documentId`, for a page kpa had no
login for, where the find script hadn't run. A `fill` message that carries
`fromSearch` is sent to kpa as `from_search`. A `search` message whose query
isn't text is `malformed_request`, and the background refuses both before it
asks kpa. The background raises five errors of its own:
`unsupported_page` (the tab isn't `http` or `https`), `origin_changed` (a
pick for a page that isn't the one listed), `fill_failed` (the script
couldn't write into the page), `host_unavailable` (the browser couldn't
start or keep the host: it isn't installed, or it exited without
answering) and `busy` (a passkey request while another of the tab's is held
or at kpa, § 6.5). A `version_mismatch` carries the extension's own version as
`extension_v`. The content script's `refresh-badge`, and the `has-login-form`
and `stop` messages the background sends it, are the badge's (§ 5.8). A
relay's connection, and the `stop-passkeys` message the background sends the
relays, are passkeys' (§ 6.5).

### 7.5 Signing in with a passkey

A passkey is what a KeePass client stores on an entry, which may be a login
too (`kpa passkeys` lists what kpa reads of them; [`protocol.md`](./protocol.md)
has the attributes). `passkey_sign_in` answers a page's WebAuthn request for
one. The extension sends it (§ 6.5); what this section says of a client is what
the protocol expects of one. The request carries the page's `origin` and
the tab's `top_origin`, the
relying party's id as the page named it (`site`, text kpa takes as it is and
compares byte for byte), the credential ids the site accepts (`allow`, none
if it named none), the `challenge` to sign and `waiting`, which says the page
asked as it loaded and waits for a passkey to be picked (§ 6.5). `allow` and
`challenge` are
base64url without padding, read strictly: another alphabet, padding, white
space or bits left over is `malformed_request`. The request is one line under
the socket's cap of 64 KiB, which bounds the list. kpa goes through it in
this order:

1. **The gate** (§ 5.5), read first: a requester outside the desktop, or a
   display session that isn't active and unlocked, is `no_display`, and
   nothing of any database is read for it.
2. **The origin and the site.** kpa serves an `https` origin, or an `http`
   one whose host is `localhost` or a name under it, which browsers treat as
   secure without TLS; a frame whose origin is the tab's, in scheme, host
   and port; and a `site` that is the origin's host or one of its parent
   domains, on a label boundary (`github.com` from `gist.github.com`, never
   from `evilgithub.com`). A host that is an IP address has no site's id.
   Anything else is `site_mismatch`: kpa signs nothing, and a client is
   expected to leave the request to the browser, which refuses it or applies
   its own rules. There is no public suffix list: a browser doesn't let a
   page use a public suffix as its site's id, so no passkey a browser made
   has one, and one a database holds for it was made by whoever wrote the entry.
   An origin that isn't `http` or `https` is `malformed_request`, as for
   every request. `site` is compared as the page named it, so one that isn't
   in the form a host is read in (lower case, no trailing dot, an IDN host as
   punycode) is never the host's or a parent of it.
3. **The candidates**: the passkeys of the unlocked databases that set
   `serve_passkeys`, in config order and then entry order, whose site id
   equals `site` byte for byte (no subdomain or suffix matching: a passkey
   is for the site it was made for) and whose credential id is on `allow` if
   there is one. kpa reads a passkey's private key only for those whose
   attributes answer, to know it can sign, and drops it at once. A
   credential id found twice is one candidate, the first; a locked or
   changed database has none. A locked one is the next step's. For a request
   with `waiting`, only the databases that have `autofill` on for `site` (§ 8)
   count here and in the next step: another database's passkeys for the site
   are neither candidates nor offered, and none of its entries is read.
4. **The locked databases on offer**: each locked database that sets
   `serve_passkeys` (one whose file changed since its unlock is locked by the
   read, and is one too) whose unlock nobody is doing, and whose cache of
   hashes (§ 7.6) holds a passkey that answers: one for `site`, and with its
   credential id on `allow` if there is one, that no candidate is already. A
   locked database's file is never read: what is known of it is the cache.
   With no candidate and none on offer, the answer is `not_found`, with no
   prompt: the browser handles it. A database whose unlock is under way is
   not offered, and nothing is asked of it here: it is someone else's.
5. **The approval**, on screen only, by `passkeys.confirm_prompt` (§ 8), a
   dmenu-style program given the choices on stdin, one per line, which prints
   the one chosen. What is asked first depends on what there is:
   - One candidate and nothing on offer: it depends on its site's `confirm`
     (§ 8). With `"always"`, or `"once"` when the user hasn't approved this
     passkey since its database was unlocked, kpa asks `Approve sign-in to
     github.com as "alice"?`, with the lines `Allow`, `Use another
     authenticator` and `Deny`. With `"never"`, or `"once"` and approved
     already, it asks nothing and goes to step 8, and watches no requester
     (§ 7.3), since there is no prompt to end.
   - One locked database and no candidate: no choice to make, so the first
     question is its password prompt (step 6).
   - Otherwise a choice: `Sign in to github.com with which account?`, with a
     line `alice [personal]` for each candidate, `Unlock work` for each
     database on offer, then `Use another authenticator` and `Deny`. A
     locked database's line names it, since kpa can't name an account it
     can't read.

   A choice is always asked, whatever the passkeys' `confirm`: choosing is the
   question. So a site that is `"never"` asks while another of its passkeys is
   in a locked database that is on offer, and while two accounts can answer. For
   a request with `waiting` only the databases that have `autofill` on count
   (step 3), so another database's accounts are no choice. An account picked is approved, and with `"once"` the grant is kept for that
   passkey until its database locks. A sign-in that asks nothing has no
   `Use another authenticator` line, since no prompt shows one: for a site
   whose passkey is on a hardware key or a phone too, the override has to go
   for the browser to be asked (§ 8). A request with `waiting` has none in
   either prompt: its page is with the browser already, which a `Deny` leaves
   it to. A dismissed password prompt that was the first question is
   `another_authenticator` for it too: a client leaves a waiting page to the
   browser for every answer but an assertion.

   At most 20 accounts are listed, the first in config order and then entry
   order: a longer list would be no use to choose from, and every line goes to
   the program before it answers. A line equal to an earlier one is
   numbered (`alice [personal] (2)`), so every line is distinct and none can
   equal `Deny`; the answer is matched against the lines kpa wrote, never
   parsed, and any other output, a failed exit or no output is a refusal.
   The prompt data is `v`, `site`, `accounts`, a list of `{"name",
   "database"}` in the order of the account lines (empty when there are no
   candidates), and `unlock`, the names of the databases on offer in the
   order of their lines, left out when there are none. The approval, of one
   account with nothing on offer, has `database` too, the database's name as
   the config gives it, the way every prompt about one database does; a choice
   has none, each account naming its own. Names are escaped as every string of
   the prompt data is, and cut to 40 bytes for an account's name and 24 for a
   database's in `accounts`, limits chosen rather than measured; the site is
   shown whole. `Use another authenticator` is `another_authenticator`,
   which tells a client to leave the request to the browser, as if kpa had no
   passkey for the site. The prompt shares the queue of every other
   prompt, ends after `passkeys.confirm_prompt_timeout`, and ends with a lock
   of any database a candidate is in or an `Unlock` line is for (a lock of
   everything included), whether it is on screen or waits its turn, and when
   the requester leaves (§ 7.3): no one is left to take an answer, and nothing
   is typed into it. The gate is read once the prompt has its tokens, so a
   screen lock either shows in that read, which refuses, or cancels a token:
   no program is started for the prompt once kpa knows the screen is locked,
   and the answer is `no_display`, as at the request's own gate. An approval
   that comes as the requester leaves isn't taken. An account picked is
   signed with as step 8 says, and the databases on offer stay locked.
6. **The unlock**, when the user picked an `Unlock` line or it was the one
   thing to ask: the unlock's four steps (§ 5.6), asking on screen with
   `password_prompt`: `Unlock database work to sign in to github.com?`, with
   the data `{"v":1,"database":"work","site":"github.com"}`, the database as
   the config names it, as the popup's unlock gives it. The message shows the
   database cut to 24 bytes, and the site whole. The gate is read once the
   unlock has its token, which is what keeps a prompt from being raised behind
   a screen lock. The password prompt ends after `password_prompt_timeout` and
   with a lock of the database, and not when the requester leaves: what the
   user types into it is the master password, and a requester that could take
   the prompt away, a page that aborts its request while the user types, would
   choose where the rest of the typing goes, which is the page's own window
   behind. A requester that left before the prompt was raised raises none,
   and the Touch ID sheet that may come first, which takes no typing, ends
   with the requester, and no password prompt follows a sheet that ended so.
   The password typed after the requester left unlocks the database, since
   the user typed it and its key derivation can't be called back, and the
   sign-in stops there: nothing more is asked and nothing is signed. The
   timeout can still take the prompt away while the user types, at a moment
   the requester can work out (T-23). A database that is
   unlocked by now, because someone else did it since the offer, is not asked
   for again, and one whose unlock someone else has started since is `refused`.
   Answering the prompt with no output is an answer of no password, as it is
   for every unlock, the way into a database that has a keyfile and no
   password: it is not a dismissal, and a database that has a password refuses
   it, which is `refused`. A dismissed prompt, which is the program exiting
   with a failure, is `another_authenticator` when it was the first question
   asked, a password prompt alone with no line that hands the request back; it
   is `refused` when the user picked the unlock from a choice that had one, as
   every other end is: a timeout, a lock, a wrong password, a file that
   changed, a database that can't be opened, and a prompt that couldn't be
   shown.
7. **After the unlock** the request goes on with that database's passkeys
   alone, read as in step 3. The account the first question listed, if it
   listed any, is dropped: the user said the account is in the database they
   unlocked. One passkey is an approval, or goes to step 8 with no question
   where its `confirm` doesn't ask, and several are a choice, asked as in
   step 5, with no `Unlock` line. The unlock approved nothing: a `"once"`
   passkey asks, since nothing of it was approved in an unlock that has just
   begun, and a `"never"` passkey is signed with as soon as the password is
   typed. A database that
   holds none for the site, as when its cache listed a passkey the database has
   lost, is `refused`: the user typed a password for it, and the browser's own
   dialog after that would be a second surprise. The unlock rewrote the cache,
   so the next request doesn't offer it again.
8. **The signature**, in the unlock the passkey was found in, for a sign-in
   that asked nothing as for one the user approved: if the database was locked
   since, or locked and unlocked again, the answer is `refused` and nothing is
   signed. A sign-in the user approved on screen
   counts as activity (§ 5.7) and, with `confirm = "once"`, is kept for that
   passkey in the same hold of the database that signs, so an approval can't be
   kept in an unlock it wasn't given in. The assertion is the credential id, the
   authenticator data (the SHA-256 of the site, the flags and a signature
   counter of 0), the signature and the user handle. User presence and user
   verification are set on every sign-in: kpa's basis is the unlocked
   database and the user's approval on screen, or, where the site's `confirm`
   asks for none, that setting. Backup eligibility and backup state are the
   entry's (`KPEX_PASSKEY_FLAG_BE` and `KPEX_PASSKEY_FLAG_BS`, `1` or `true`
   in any case sets one, a missing attribute sets it too, and a passkey is
   only backed up if it can be). The signature is ASN.1 DER for ES256, the
   raw 64 bytes for EdDSA, PKCS#1 v1.5 with SHA-256 for RS256, over the
   authenticator data and the SHA-256 of the client data. The client data is
   written by kpa, not the page: `{"type":"webauthn.get","challenge":"…",
   "origin":"https://github.com","crossOrigin":false}`, with the challenge as
   base64url and the origin as kpa checked it, so a site rejects an
   assertion relayed from a page of another origin.

`refused` is a deny, a prompt that was cancelled, timed out, or couldn't be
run, an unlock the user chose that didn't happen, a database that held no
passkey for the site once unlocked, and a lock before the signature. A
requester that left is answered `refused` too, to a connection nobody reads.
The answer carries no database and no detail. A refusal never signs, and the
private key is parsed for each signature and zeroized when it is dropped.

### 7.6 What kpa keeps of a locked database's passkeys

A locked database gives kpa nothing to read, so what tells a sign-in that one
holds a passkey for the site is a file its last unlock left: the cache of
hashes. Each unlock of a database that sets `serve_passkeys`, whichever front
end it came from, scans it as `kpa passkeys` does and writes
`$XDG_CACHE_HOME/kpa/passkeys/<database>` (on a Mac
`~/Library/Caches/kpa/passkeys/<database>`), where `<database>` is the name in
the config, in the cache directory beside the SSH key cache. The file is mode
0600, and written whole and renamed over the old one, so a reader never sees
half of it.

It has a line for each passkey kpa can sign with, in entry order: two SHA-256
digests of 64 lowercase hex digits each, a space between them, and a line
feed. The first is the digest of the site's id as the entry stores it, the
bytes `site` is compared with, and the second the digest of the credential
id's decoded bytes, which is what `allow` names. Nothing else is in it: no
database name, count, timestamp, site, account, title, entry or key. A passkey
kpa skips isn't in it. A database that holds none gets an empty file, which
says that none are known, where no file says that nothing is.

- **A lock leaves it**, on purpose: it is what is known while the database is
  locked. Each unlock replaces it. kpa never deletes a file: one that is left
  by a database that is no longer in the config, or no longer sets
  `serve_passkeys`, is never read, since only a database that serves passkeys
  is looked at.
- **It can be out of date.** A passkey removed from the database stays in the
  file until the next unlock, which is then offered for it and finds nothing
  (step 7); one added is known from the next unlock on.
- **With no file**, as for a database no unlock has left one for, or no cache
  directory (neither `$XDG_CACHE_HOME` nor `$HOME` is set, or on a Mac no
`$HOME`), nothing is known of
  the database: it isn't offered. An unlock scans the database all the same,
  for the lines it logs, and writes nothing. A line that isn't two digests is
  dropped, and at most 4 MiB of a file are read, which is 32,000 passkeys.
- **Who can read it** is the user and what runs as them. What it gives away
  is a way to test a guessed site against it, and the number of passkeys:
  the digest of a site's id is no secret, every assertion carries it. The
  credential id is hashed because clients keep it as a protected value, and
  equality is all the lookup needs. A process of the user can edit it, which
  offers an unlock for a site the database holds no passkey for, or leaves
  one out.
- **The scan parses each passkey's key**, so the cache lists only what kpa can
  sign with, and does it under the core's lock: an unlock of a database with
  many passkeys takes that much longer, and other requests wait for the core
  while it runs. It logs each entry it skips at `debug`, by the entry's uuid,
  the database and the reason in words of kpa's own (`passkey scan: skipped
  entry <uuid> in "work": a site id that is an IP address`), never the entry's
  title or its site's id. It says which of the database's
  `[[database.passkey]]` overrides (§ 8) found no passkey, as a `warn` at each
  unlock. A file that can't be written is a `warn`, and the
  database is unlocked and served all the same. `kpa passkeys` reads it too, for the count
  it gives of a locked database ([`protocol.md`](./protocol.md)).

## 8. Configuration

| Setting | Where | Default | Meaning |
| --- | --- | --- | --- |
| `serve_logins` | `[[database]]` | `true` | Offer and fill this database's logins in the browser |
| `serve_passkeys` | `[[database]]` | `false` | Sign pages in to sites with this database's passkeys, after an approval on screen unless a site's `confirm` says otherwise (§ 7.5) |
| `autofill_passkeys` | `[[database]]` | `false` | Whether a page that waits for a passkey, as its login page loads (passkey autofill), is answered by this database's passkeys, for each of its sites, unless the site's `autofill` says otherwise (§ 6.5). A config error unless `serve_passkeys` is set too |
| `confirm_prompt` | `[passkeys]` | none; required once a database sets `serve_passkeys` | The prompt program, dmenu style (§ 7.5) |
| `confirm_prompt_timeout` | `[passkeys]` | `password_prompt_timeout` | How long the confirm prompt may stay open unanswered before it is killed and the sign-in refused |
| `relying_party` | `[[database.passkey]]` | required | The site's id the override is for, as `kpa passkeys` prints it: in lower case, as a page's host is. Matched byte for byte, and within this database only |
| `confirm` | `[[database.passkey]]` | `"always"` | When a sign-in with the site's passkeys in this database asks: `"always"`, `"once"` or `"never"` |
| `autofill` | `[[database.passkey]]` | the database's `autofill_passkeys` | Whether a page of the site that waits for a passkey is answered by this database's passkeys, with the prompt `confirm` says (§ 6.5, § 7.5). Set, it wins over the database's, either way |

```toml
[passkeys]
confirm_prompt = ["sh", "-c", "exec fuzzel --dmenu --prompt \"$KPA_PROMPT_MESSAGE\""]

[[database]]
name = "personal"
path = "~/databases/personal.kdbx"
serve_passkeys = true       # also sign in to sites with its passkeys
# autofill_passkeys = true  # and answer a login page that waits, for all

  [[database.passkey]]
  relying_party = "git.example.org"
  confirm = "once"          # one approval per unlock, then it signs in at once
  autofill = true           # a login page of the site that waits for a passkey is answered too

[[database]]
name = "work"
path = "~/databases/work.kdbx"
serve_logins = false        # never offered or filled in a browser
```

An unknown key in `[[database]]`, `[[database.passkey]]` or `[passkeys]` is a
config error naming it: a misspelt `serve_logins` would otherwise serve the
database it was meant to keep out. `serve_logins` and `serve_passkeys` are
apart: a database can serve either, both or neither. When every database sets
`serve_logins = false` and none sets `serve_passkeys = true`, kpa opens no
browser socket. Without `passkeys.confirm_prompt`, `kpa serve` refuses to start
once a database sets `serve_passkeys`. The unlock a sign-in raises for a locked
database asks with `password_prompt` and ends after `password_prompt_timeout`,
as every unlock does. [`config.example.toml`](../config.example.toml) documents
the keys.

`"always"`: every sign-in asks. `"once"`: the first sign-in with a passkey after
each unlock asks, and the approval holds until the database locks; it is for
that passkey, not for the site's other accounts. `"never"`: no sign-in with it
asks. Where there is a choice to make (several accounts, or a locked database
on offer beside one) kpa asks whatever `confirm` says, so the setting changes
something only where one passkey can answer. A sign-in that asks nothing is
signed with at once and doesn't reset the database's idle timer. It also has no
`Use another authenticator` line: a site whose passkey is on a hardware key too
has to be left to the browser by removing its override, or, for `"once"`, after
the database locks.

A site has autofill on where its override sets `autofill = true`, or sets none
and its database sets `autofill_passkeys = true`: a site with no override has
its database's, and `autofill = false` turns one site off under a database
that sets it. With it on, kpa answers a page of the site that waits for a
passkey, once the page is in front, as it answers the site's button: the
password prompt for a locked database, the account prompt for several accounts,
the approval `confirm` asks for. A database that sets `autofill_passkeys`
answers a login page of every site it holds a passkey for, so a site that
shouldn't asks, or with `"never"` signs in, as its page opens unless it says
`autofill = false`. `confirm` is the one approval rule however the page asks,
since the page chooses how it asks: with `"never"`, or `"once"` after its first
approval in the unlock, opening the login page signs in with no prompt, and with
`"always"` it asks as the page opens. Without it the browser alone answers a
page that waits. That is a convenience, not a boundary (G-16.6), since
`confirm` governs a signature asked for the button's way alike.
kpa answers one waiting request for each page load: a `Deny` isn't asked again
until the page is loaded again, and a request that ends before kpa has answered
it, as the first of two does in Firefox, or is answered `busy` because the tab
has another request under way, leaves the turn to the live one. Only
the databases that have `autofill` on for the site count for a page that
waits, so an account of the site in another database is no choice for it: with
`confirm = "never"` on the one that counts, the page is signed in with no
prompt where the site's button would ask which account. The prompts of a page
that waits have no `Use another authenticator` line, and a `Deny` leaves the
page with the browser's own passkeys and password.

An override is for a site's id, and a page may name a parent domain of its host
as its site (§ 7.5 step 2), so `confirm = "never"` for `github.com` also covers
a request from a page on `gist.github.com`, or on any other host under it:
whoever serves such a page gets an assertion with no prompt. The same
credential in two databases is one candidate, from the first database that
serves it (for a page that waits, the first that has `autofill` on for the
site), and that database's `confirm` decides; while it is locked, the other
copy is the candidate (for a page that waits, if its database has `autofill`
on for the site too) and its own `confirm` applies, which can be `"never"`
where the first said `"always"`.

Databases that don't set `serve_passkeys` can't have overrides. A
`relying_party` given twice in one database, one that isn't a host
name in lower case, and overrides or `autofill_passkeys` under a database that
doesn't set `serve_passkeys` are config errors naming the database. An override
that matches no passkey kpa can sign with in its database, whatever it sets, is
a warning in the log at each unlock of it, since a database may not have been
unlocked on this machine yet: `passkey scan: [[database.passkey]] for
"git.example.org" in "personal" matches no passkey kpa can sign with`. `kpa
passkeys` shows the `confirm` and `autofill` in force for each passkey
(`--full`), and `kpa passkeys --toml` prints a block per site and database to
paste into the config, with the `autofill` in force written out.

## 9. Installing

### 9.1 What is installed

Per user:

1. **The extension**, in each browser profile (§ 9.2).
2. **A host manifest**, `kpa.json`, in each browser's directory for them:
   `~/.mozilla/native-messaging-hosts/` for Firefox,
   `~/.config/chromium/NativeMessagingHosts/` for Chromium, and each
   other Chromium-based browser's own (`~/.config/google-chrome/`,
   `~/.config/BraveSoftware/Brave-Browser/`, `~/.config/vivaldi/`), under
   `$XDG_CONFIG_HOME` where it is set. It names
   `kpa-browser-host` by absolute path and the extension that may start
   it, by id:

```json
{"name": "kpa", "description": "kpa", "type": "stdio",
 "path": "/path/to/kpa-browser-host",
 "allowed_origins": ["chrome-extension://<id>/"]}
```

   Firefox's has `allowed_extensions` with the extension's id instead of
   `allowed_origins`.

The extension's manifests fix its ids. Chromium derives an id from the
public `key` in `manifest.chromium.json`: the first 16 bytes of the
SHA-256 of the key's DER, in hex, with the digits 0 to f written as a to p.
Firefox's is the `gecko.id` in `manifest.firefox.json`. The Nix package
derives both ids from those files when it builds, and `kpa browser
register` holds them as constants that a unit test checks against the
files, so no manifest names an id the extension doesn't have.

The user doesn't write the manifests: the home-manager module links them
(§ 9.3), `kpa browser register` writes them without it (§ 9.4), and a
browser package that takes a list of native messaging hosts finds them in
kpa's package (§ 9.3).

### 9.2 The extension's packages

The extension's version is kpa's, read from `Cargo.toml` when the trees are
built (`nix build .#extension-chromium`, `.#extension-firefox`), so
release-please's bump of `Cargo.toml` is the only bump a release needs.
Each release builds two packages:

- **Chromium-based browsers** load the extension unpacked, with the
  browser's developer mode on. Its manifest carries a fixed public `key`,
  which fixes its id, so the host manifest can name it. The release
  attaches the directory as a zip.
- **Firefox** keeps only extensions Mozilla has signed. The release
  workflow has each version signed through addons.mozilla.org's (AMO's)
  unlisted channel and attaches the signed `.xpi`. That signing is usually
  automatic, but AMO may hold a version for review before it signs it. The
  manifest carries a fixed `gecko.id`. A build between releases is
  unsigned: Firefox loads it as a temporary add-on, or keeps it in the
  Developer Edition, Nightly and ESR builds with signature checks turned
  off.

The extension job of `.github/workflows/release.yml` runs when a release
is published, and by hand. It builds both trees and checks that the version in each is
the release's tag, so a tag on a commit that wasn't bumped fails before
anything is attached or signed. It packs the Chromium zip, checks that it
is a zip whose manifest has the right version and its `key`, and hands it
over as a workflow artifact, all before it touches the Firefox package. It
then lints and builds the Firefox package with `web-ext`, signs it
(`web-ext sign --channel=unlisted`), checks that it is a zip whose manifest
has the right version and id, and hands that over too. The `publish` job
of the workflow attaches the artifacts to the release, also when the
extension job failed, so that whatever happens to the signing, the release
has the zip.

The signing step waits up to 45 minutes for AMO to sign the package
(`--approval-timeout`), and the job's own limit is an hour. When the wait
runs out the step fails, so that the failure gets noticed, and its error
says what to do by hand: once the version is approved, download the signed
`.xpi` from AMO's developer hub, save it as
`kpa-extension-firefox-<version>.xpi` and upload it with
`gh release upload <tag>` and that file. The signing credentials are
repository secrets that reach the signing step's environment alone, and
the job can only read the repository: the `publish` job, which builds
nothing, is the one that can write the release's assets. Without the
credentials, as in a fork, the signing is skipped and the release carries
the Chromium zip alone: an unsigned Firefox package is never attached.

Run by hand without a tag, the job builds and checks both packages
and signs and attaches nothing. Run with the `tag` input, which names an
existing release, it checks out that tag, builds and checks both packages
(the version must be the tag's) and has `publish` attach the Chromium zip to
that release, replacing one already there. It signs nothing, since AMO refuses
a version it has already been sent: that release's Firefox package is
attached by hand, as above. The release workflow is apart from
release-please's, so that a run by hand doesn't run release-please.

The extension doesn't update itself: a new kpa release comes with new
packages to install, and until then the popup reports a version mismatch
if the protocol changed. A Firefox package that fetched each release's
update on its own would run ahead of a kpa its user has pinned.

### 9.3 The home-manager module

`services.kpa.browsers` lists the browsers to write host manifests for
(`"firefox"`, `"chromium"`, `"google-chrome"`, `"brave"`, `"vivaldi"`),
none by default. For each one listed, the module links the package's
manifest where that browser reads it. On Linux that is
`~/.mozilla/native-messaging-hosts/` for Firefox and `NativeMessagingHosts/`
under the browser's directory in the config home for the others. On a Mac
every browser's is under `~/Library/Application Support/`: `Mozilla/` for
Firefox, `Chromium/`, `Google/Chrome/`, `BraveSoftware/Brave-Browser/` and
`Vivaldi/` for the others, each with a `NativeMessagingHosts/` below. When a Chromium-based browser is listed, it
also links the unpacked Chromium extension at a stable path,
`$XDG_DATA_HOME/kpa/browser-extension` (`xdg.dataFile`), the one to load,
so an upgrade reaches the browser at its next start. Firefox needs no
unpacked tree, so listing it alone links none. Installing the extension in
a profile is the user's step. The option requires `services.kpa.enable`,
which an assertion checks.

The package generates the manifests, so they carry the ids derived from
the extension's own manifests (§ 9.1) and the module and `kpa browser
register` can't name different ones. It carries them at
`etc/chromium/native-messaging-hosts/kpa.json` and
`lib/mozilla/native-messaging-hosts/kpa.json`, where browser packages that
take a list of native messaging hosts look for them, each naming
`kpa-browser-host` in the package by its store path, and the unpacked
Chromium extension at `share/kpa/browser-extension`.

### 9.4 Without home-manager

`kpa browser register` needs no daemon. It writes `kpa.json` into the
manifest directory of each browser § 9.3 lists whose own configuration
directory exists (on Linux `~/.mozilla` for Firefox and the browser's
directory in the config home for the others; on a Mac the browser's
directory under `~/Library/Application Support/`), and says on stdout what it did for each:
wrote it, found it already up to date, or left it alone as managed
elsewhere. With no such browser it prints `wrote nothing: no supported
browser has a configuration directory` and exits 0.

It names `kpa-browser-host` by the path it is found at on `PATH`, without
following links: a Nix profile's `bin/kpa-browser-host` is a link that
outlives an upgrade, while the store path behind it can go at the next
garbage collection. A relative `PATH` entry is skipped, since a manifest
needs an absolute path, and the command fails if the host isn't on `PATH`.

- A manifest already as it would write it is left alone, so the command
  can run again after kpa moves.
- A manifest that is a link is left alone and reported as managed
  elsewhere, with exit status 0: a package manager or a home-manager
  module almost always owns it, and a file in its place would make that
  owner's next activation fail.
- A new manifest takes the old one's place whole, written to a temporary
  file and renamed, so a browser never reads half of one.
- A browser whose manifest can't be written is reported on stderr and the
  command exits non-zero, but the other browsers are still written.

On Linux the browsers' directories come from `$HOME` and `$XDG_CONFIG_HOME`,
and on a Mac from `$HOME` alone. A
variable that is empty or holds a relative path counts as unset, as the
XDG Base Directory specification says, and `kpa serve` and every other
command find their config file by the same rule.

### 9.5 Sandboxed browsers

A Flatpak or Snap browser can start a native host only inside its sandbox,
where kpa's socket isn't reachable, so its extension reports kpa as not
installed. kpa doesn't support them.

### 9.6 Day to day

| Action | What happens |
| --- | --- |
| Pressing the shortcut, or clicking the toolbar button, on a site's login page | It lists the site's logins from the unlocked databases, and an `Unlock` button per locked one. The fields a pick would fill are highlighted, and each login says which it fills |
| Opening the popup on a page kpa reads wrong | The highlight is on the wrong fields, or missing: the user closes the popup and uses `kpa pick` instead |
| Picking a login: Enter for the first, 1 to 9 for the others | Its username and password are filled, and the caret is in the password once the popup has closed. The user submits the form, with Enter if they like |
| Opening the popup on a sign-up form | Nothing is highlighted, and the popup says the page looks like a sign-up |
| Opening the popup on a change-password form | The current password's field is highlighted, and a pick fills it alone |
| Picking a login on a username-only page | The username is filled; on the password page that login is listed first, selected and marked `last pick`, so Enter fills the password |
| Picking a login on a page asking for a code | The current TOTP code is filled |
| Pressing `/` and typing | The search field takes the text; the results, from every unlocked database, take the place of the page's logins, with a count, and the Unlock lines go. A result that isn't for this page shows its host in the warning colour behind a ⚠, or `no URL` |
| Picking a search result for another site, or with no URL | The page's fields are filled as for any login, with no prompt |
| Pressing Esc in the list | The popup closes |
| Pressing the down arrow, Tab or Esc in the search field | The focus goes back to the list, with the query and its results as they were; in Firefox, Esc closes the popup |
| Picking `Unlock work`, by click, Enter or its number | The popup waits; kpa asks `Unlock database work to find a login for example.com?`; once it is answered, the popup, if it is still open, lists the database's logins, and opening it again does |
| A pick of a login whose database has locked or changed on disk since the list | The popup lists again and says the database is locked |
| A site with no login in kpa | The popup says so |
| Turning on the badge in the extension's settings | The browser asks to allow the extension to look at every page. Once it is allowed, the toolbar icon shows the number of logins kpa has for a page with a login form, and nothing for none |
| Turning the badge off, or taking the permissions back in the browser | The content script stops and every badge goes |
| Turning on `Sign in with passkeys from kpa` in the extension's settings | The browser asks to allow the extension to read and change every site, unless the badge has that access already. Pages that are open take effect when they next load |
| Pressing a site's "sign in with a passkey" button, for a site kpa holds a passkey for | kpa asks on screen, `Approve sign-in to example.com as "alice"?`. Allow signs the page in; Deny is the error a declined request gets |
| The same, for a site with `confirm = "once"`, after its first approval in this unlock | The page is signed in with no prompt, until the database locks |
| The same, for a site with `confirm = "never"` | The page is signed in with no prompt. kpa asks only if the site has another account in an unlocked database, or a passkey in a locked one |
| The same, for a site whose passkey is in a locked database | kpa asks for the database's password, `Unlock database work to sign in to example.com?`, then to approve the sign-in as above, unless the site's `confirm` says it needs none. With an unlocked passkey for the site too, the first question lists both, with an `Unlock work` line. Dismissing the password prompt, when it is the first question, hands the request to the browser |
| The same, for a site kpa holds no passkey for | The browser handles it, with no prompt from kpa |
| Opening the login page of a site that has `autofill` on, in a tab in front | kpa asks as for the site's button: `Approve sign-in to example.com as "alice"?`. Allow signs the page in. Deny leaves it waiting for the browser's own passkeys or a password, and kpa doesn't ask again until the page is loaded again |
| The same, with `confirm = "never"`, or `"once"` after its first approval in this unlock | The page signs in as it opens, with no prompt |
| The same, in a tab in the background | Nothing, until the tab is in front |
| The same, with the passkey in a locked database | kpa asks for its password, `Unlock database work to sign in to example.com?`, then as above; dismissing the prompt leaves the page with the browser |
| Opening the login page of a site that doesn't have `autofill` on | Nothing from kpa: the browser's own passkeys are offered |
| Turning passkeys off, or taking the permissions back in the browser | The scripts are unregistered, and the pages that are open leave their requests to the browser |
| An `http` page of a site saved as `https` | No login is offered |
| Screen locked, or the browser outside the desktop | The popup says kpa can't fill here |

## 10. Claims

What kpa claims here and what it accepts, in the terms of
[`threat-model.md`](./threat-model.md), which carries them as G-3.7, G-3.8,
G-12.6, G-12.7, G-16 and G-17, and in the clauses and threats those cite.

**The boundaries.** kpa's browser socket (TB-9), whose untrusted side is
every process of the user: the host a browser starts, and anything else
running as the user. And the page (TB-10), whose untrusted side is
everything it can do to the fields the extension reads and fills.

**Claims**

- **Read-only holds** (G-1). No request writes a database. The files kpa
  writes for the browser are a host manifest, from `kpa browser register`,
  which the user runs (§ 9.4), and the cache of hashes an unlock of a database
  that serves passkeys leaves in kpa's cache directory (§ 7.6).
- **Secrets leave by a second route** (G-3.7): a `fill` answer on the
  browser socket, carrying only the fields the request names (username,
  password, the current TOTP code; never notes, other fields, attachments
  or the TOTP seed), of an entry offered for the origin the request
  claims, in a database that doesn't opt out, for a requester on the
  desktop while the display session is active and unlocked. No other
  response on any socket carries a secret but an assertion's.
- **A passkey sign-in's assertion is a third route** (G-3.8): the signature
  with the credential id and user handle, which the site that made the
  passkey holds already. The private key never leaves.
- **The extension reaches only what the socket speaks** (G-16.1): a site's
  logins, a search, a fill, an unlock and a passkey sign-in, which kpa signs
  only after the user approves it on screen, unless the site's `confirm` says
  otherwise (§ 8). It can't `list`, `copy` or
  `ssh_approve`, and can't reach a database that opts out, even once a page
  has taken it over.
- **A page gets only what is filled into it**, after a pick on its own tab
  (G-16.2, G-16.3). It can't start a fill or list logins, and can't tell
  the extension is installed before the popup is opened on its tab, unless
  the user has turned on the badge (§ 5.8), whose content script changes
  nothing in the page and gives it nothing to see, or passkeys (§ 6.5), whose
  scripts a page can see. A login is filled only
  into the fields highlighted before the pick, in a frame of the origin kpa
  matched, never into a field the visibility check refuses (§ 5.2), and never submitted.
  Where the browser names documents, a tab that has moved to another origin
  since the list gets nothing: the background sends the values only after
  the script's injection reports the listed document. On Chromium a page that
  moves the tab while that injection is pending gets the values into its
  document's extension world, where nothing is written (§ 5.4).
- **A login goes only to the hosts its entry names**, for the fills the
  extension makes from the page's own list (G-16.4, § 4.3): a look-alike
  domain, a parent domain and an `http` page of an `https` site get
  nothing. A fill of an entry the user found by a search skips that rule and
  nothing else (§ 5.5).
- **No prompt where nobody can see it** (G-12.6, G-12.7). An unlock from the
  popup, the unlock a passkey sign-in raises and the approval of a sign-in are
  asked on screen only, for a requester on the desktop while the display
  session is active and unlocked.
- **A lock ends it** (G-5, G-6). kpa keeps nothing per fill; a lock ends a
  password prompt and a confirm prompt in flight, and the grants kept under
  `confirm = "once"` (§ 8). The answer's buffers in kpa and in the host are
  zeroized.
- **Nothing persisted** (G-4). The extension stores on disk only the
  badge's setting (§ 5.8) and passkeys' (§ 6.5) and keeps in memory, for five
  minutes, only the
  database and uuid of an entry picked for a username (§ 5.4), none of
  which is an asset; and a fill's log line names the entry and fields,
  never the site. kpa keeps two hashes of each passkey of a database that
  serves them, and nothing else of them, for as long as the user leaves
  them (§ 7.6).
- **The socket's input is only data** (G-11). Requests are bounded, a
  malformed or flooding client is refused without crashing the daemon, and
  the decoder and the host's frame reader are fuzzed.
- **Entry content is only data** (G-10). Titles and usernames are shown as
  text in the popup, and entry URLs are parsed for matching, never fetched.
  A search shows the host of one, as text.

**Accepted**

- **Any process of the user can reach the socket and fill any login, for
  any origin it claims** (NG-1, T-18), as it can `copy` it, and can search
  the titles, usernames and URL hosts of the unlocked databases that serve
  logins, as it can `list` them. Matching keeps
  the user's own clicks from filling the wrong site; it is not a boundary
  inside the uid.
- **The origin is the browser's word**, passed on by the extension
  (ASM-9). The popup shows the logins kpa matched for it.
- **The extension is trusted inside the browser** (ASM-9). It sees the
  logins it lists and the values it fills. A compromised extension gets
  what the browser socket serves (§ 7.3): through `search` and `fill`, the
  logins of the unlocked databases that serve them.
- **What the page does with a filled value** (NG-5). A page on a host an
  entry covers gets that entry's values when the user picks it there:
  through a flaw in the site, or content of someone else's on a subdomain
  the entry's URL covers.
- **Whoever writes entries in a served database can add a login** (ACT-4,
  T-13). An entry planted with a site's URL, or with a public suffix as its
  URL, shows up under the title its author chose. Filling it gives the page
  its author's values, nothing of the user's.
- **The badge asks kpa without the popup** (T-26, T-28). With it on, the
  extension reads every `http` and `https` page for a login form and asks
  kpa for the logins of the origin of those that have one, at most about
  twice a second for a page that adds and removes a form. The count goes to
  the icon and never to the page.
- **A page can start a passkey request** (T-23, T-28, T-29). With passkeys on,
  a page can call `navigator.credentials.get` as often as it likes, and the
  extension asks kpa for at most two requests a second of a tab, each answered
  `not_found` unless kpa holds a passkey for the site. kpa signs only for a site
  it holds a passkey for, and asks the user on screen unless the site's
  `confirm` says otherwise (§ 8); the origin it signs for is the browser's,
  never the page's (§ 6.5). A request that says its page waits for a passkey
  is sent only once the tab is in front, and none is sent for a document once
  kpa has answered one; kpa answers it only for a site whose `autofill` is on.
  Those two are a convenience, not a boundary (G-16.6). A page can tell the
  extension is installed: the scripts it replaces `get` with aren't the
  browser's own.
- **The browser holds what it is given** (NG-5). The values pass
  through the extension's JavaScript, which can't zeroize them, and the
  page's fields.
- **The window of a write** (T-26). Where the browser names no document
  (Firefox 140 to 152), a tab that moves to another origin between the origin
  check and the write can receive the values in the extension's isolated
  world. On Chromium the same holds for a move between the script's injection
  and the one that carries the values, and a page that keeps its thread busy
  after starting a navigation sets how long that time is. In both, the values
  reach only the extension's world of the other document, where nothing is
  written and the page's scripts can't read them; Firefox, where it names
  documents, refuses the pinned injection.

## 11. Code

One front end, a second binary and the extension, and the reads they need
from the core, among them the login matching of §§ 4.1 to 4.5, which sits
below the front end. [`module-structure.md`](./module-structure.md) has every
subsystem.

| Subsystem | Is | Uses |
| --- | --- | --- |
| `frontends::browser` | the browser socket and its protocol, the listing, the fill and the unlock from the popup, the passkey sign-in (and the unlock of a database that holds the passkey), the host's relay, and `kpa browser register` | `databases`, `otp`, `logins`, `web_origin`, `passkeys`, `authn`, `authz`, `prompt`, `display_session`, `transport`, `config`, `paths` |

```
crates/kpa/src/
  bin/kpa-browser-host.rs   hardening, then the host's relay
  logins/               login matching, which no front end owns
    urls.rs             an entry's URLs: which fields hold them, and what each says of a page
    matching.rs         the rule: an entry's URLs against a page origin, and which entries are offered
    search.rs           which entries a typed query finds
    order.rs            the order logins are shown in
  web_origin.rs         the page origin, and the scheme and host an entry URL has too
  frontends/browser/
    mod.rs              the socket's path; the Api, its gate and one arm per op
    proto.rs            requests, answers and errors; the protocol's version
    logins.rs           the listing: the logins' wire form
    search.rs           the search: the results' wire form
    icons.rs            the icons of logins and results, and the 256 KiB budget of the images
    fill.rs             the fill
    unlock.rs           the unlock from the popup and its message, and the unlock on screen a
                        passkey sign-in shares
    passkeys/           the passkey sign-in: the client data, the candidates (found by
                        `passkeys`, with `confirm` and the grants added), the
                        locked databases on offer, the prompts, the flow, and
                        `grants.rs`, the `"once"` grants, which a lock ends
    host.rs             kpa-browser-host's relay: frames in and out, one connection each
    register/           the host manifests, and (`linux.rs`, `macos.rs`) the browsers' directories for them
    cli.rs              kpa browser register: find the host on PATH, register, say what was done
extension/
  manifest.json         what both browsers read
  manifest.chromium.json, manifest.firefox.json
                        the keys one browser reads alone, added at packaging
  background.js         native ports, the tab's origin, injecting the scripts, the badge
  passkey-background.js
                        passkeys in the background: registering the page script and the
                        relay, and a relay's requests
  popup.html, popup.js  the list of logins, the search and the pick
  options.html, options.js
                        the settings page: the badge's switch and passkeys'
  finder.js             finding the fields: a page's forms, and the gate a field passes
  find.js, fill.js      highlighting the fields found, and filling them
  watch.js              the content script: whether a page has a login form
  passkey-page.js       the page script: `navigator.credentials.get` in the page's world
  passkey-relay.js      the relay: a page's passkey request to the background and the answer back,
                        a waiting one held until the page is in front
  icons/                kpa's padlock, as PNGs
  test/                 the extension's tests (below)
nix/
  extension.nix         each browser's tree
  package.nix           the host's manifests and the unpacked extension, in the package
  hm-module.nix         services.kpa.browsers
.github/workflows/release.yml
                        the release's packages (its extension job)
```

- **`databases`** knows the two KeePass conventions the front end needs
  and no `keepass` type leaves it: `Entry::in_recycle_bin`, and
  `Entry::hidden_from_browsers`, true when the entry or a group above it
  carries `BrowserHideEntry` set to `true`. `keepass` reads a custom-data
  value that decodes as base64 as bytes, and `true` does, so the text and
  the bytes base64 makes of it both count. The front end reads the rest
  through `Entry::fields()` like any reader: the `URL` and `KP2A_URL*`
  fields, the title and username, and which of username, password and seed
  an entry has (`otp::has_seed`, with `otp::code` making the code).
  `Databases::unlock_in_progress` says whether an unlock holds a database's
  claim, so that a sign-in doesn't offer a database someone is unlocking.
- **`logins`** is §§ 4.1 to 4.5 as a subsystem: it takes an `Origin` and
  an entry a front end reads from an open database, and returns whether the
  entry is offered, how closely it matches, what a fill could take from it,
  what a typed query finds and the order they are shown in. It knows nothing
  of the socket's wire types, which `frontends::browser` maps its answers
  to. The reading of a page origin is `web_origin`'s, below `logins` and the
  passkey origin check alike.
- **`config`** has `serve_logins`, `serve_passkeys` and `autofill_passkeys` on
  `[[database]]`, the `[passkeys]` table and `[[database.passkey]]` with
  `Confirm`, the word it and an SSH key's `confirm` share, which refuse unknown
  keys.
  `DatabaseConfig::passkey_settings` is the one place that says how a site's
  passkeys in a database are approved and whether a page that waits is
  answered. It finds its default file, and expands `~/`, through `paths`, whose
  `home_dir` and `config_dir` the browser directories use too, and checks a
  `relying_party` is a host name in lower case through `host_name`.
- **Lock state.** The `"once"` grants are `PasskeyGrants`, each tagged
  with the token of the unlock it was given in: a lock ends that unlock, so an
  approval of it reads as none in the next. The cache of hashes is `passkeys`'
  observer, which hears an unlock.
- **`transport`** serves the control and the browser sockets: a front end
  gives it a `Handler`, and a handler that works long, as a sign-in does while
  the user is asked, can ask a `Departure` for a token that is cancelled once
  its requester closes the connection. `authz::may_receive_secret`, the gate
  `copy` and a fill share, is `authz`'s.
- **`hardening`** holds the call that forbids core dumps, which both
  binaries make first.
- **`prompt`**'s data needs no change: a question's data fields are its
  asker's, and the unlock's `site` is the browser front end's. The
  passkeys' asker takes a `Confirmation` (`Allow`, `Use another authenticator`
  if offered, `Deny`) or a `Choice` of lines to pick among, and
  `ChoiceProgram` writes either's lines to the prompt program's stdin and
  answers with the index of the line it prints.
- **`cancel`** has a token that is cancelled once any of several is, so a
  confirm prompt that lists the passkeys of several databases ends when
  any of them locks, or when the requester leaves.
- **`passkeys`** finds the passkeys that answer a request, reading a private
  key only for those, and signs, and keeps the cache of hashes (§ 7.6), which
  it writes as an observer of the core and the front ends read: it knows
  nothing of browsers.
- **Portability.** The socket, the host and the extension have no Linux type
  in an interface they share. Who is asking goes through the request-origin
  seam, and a requester leaving, which the sign-in and the host's watch of
  its stdin depend on, through the seam of that name (`input_wait/`, which
  waits with `poll` on Linux and `kqueue` on a Mac,
  [`portability.md`](./portability.md)); the socket's path is
  `frontends::browser::socket_path(runtime_dir)`, under the runtime
  directory `paths` resolves; `register/` is the host-manifest seam, with
  the browsers' directories in a file per OS. The same code serves Chromium
  and Firefox on both.
- **Dependencies.** `url`, for parsing entry URLs and putting hosts in
  their ASCII form. The extension has none.

**Testing**

- **Matching** alone: the rule's table (§ 4.3), scheme-less values, ignored
  schemes, wildcard patterns, IP addresses, IDN hosts, trailing dots,
  `KP2A_URL` fields, protected URLs, the hide mark on an entry and on a
  group, the recycle bin, entries with no username, password or seed, and
  the order. A query's words found in a title, a username and a URL
  without regard to case, all of them needed, nothing found by a protected
  value, `matches_origin` by closeness, and which host is shown.
- **The front end** against a real `Databases`, with scripted prompts,
  through its socket (`crates/kpa/tests/browser.rs`): the gate on every refused
  combination, a database that opts out, a fill asking for a field the
  entry lacks, an entry that stops matching, a changed file, a version
  mismatch, the unlock's prompt and its data, a search's results, order,
  cap of 20 and gate, and a fill of a searched entry (filled for a page its
  URLs don't name; refused for the recycle bin, the hide mark, nothing to
  fill, an opted-out or a locked database). The races are tests: a lock
  while the password prompt is up, the display session locking between the
  unlock's token and its gate, a screen that locks while a fill waits, and a
  requester that leaves while the popup's password prompt is up, which doesn't
  end it.
  Through `kpa serve`: the socket is bound, there is none when every
  database opts out or without a runtime directory, and a bind that fails
  stops the daemon. A test pins the fill's log line.
- **The host**: its relay against a socket in a scratch directory (a round
  trip, several frames, an oversized frame and the frame after it, a frame
  of exactly the cap, no daemon, a daemon that closes without answering, an
  answer of exactly 1 MiB and one byte over, stdin closed between frames
  and at every cut point inside one, stdin closed while it waits for kpa
  (the connection is closed and nothing is written), a frame whose stdin
  was closed with it not answered whatever kpa would have answered, frames
  sent ahead not read while it waits, the buffer all zero after a wipe); and the real
  binary, started with Chromium's arguments, Firefox's, none and hostile
  ones, checking several frames, a clean exit when stdin closes, the
  connection closed and the exit when stdin closes while kpa takes its
  time, no `XDG_RUNTIME_DIR`, and that its `/proc/<pid>/mem` can't be
  opened.
- **Registering**: the real `kpa` against a scratch home and `PATH`
  (`crates/kpa/tests/browser_register.rs`): only the browsers present get manifests,
  each in its own directory, a configuration home of its own moves the
  Chromium-based ones, the contents of each manifest with the Chromium id
  derived from the extension manifest's key, a link on `PATH` kept as a
  link, a second run that changes nothing (the manifests' directory is
  read-only, so a write would fail), a manifest that names another host
  rewritten, a manifest that is a link left alone while the others are
  written, no host on `PATH`, no browser installed, and one browser failing
  without stopping the others.
- **Passkey sign-in**: the origin rules, the client data's exact bytes,
  each algorithm's assertion checked against the public key, one candidate
  and several, an allow list, the cap of 20 accounts, a deny, a timeout,
  another authenticator, a program that prints a line kpa didn't offer or
  fails to run, the gate, a lock while the prompt is up, a lock between the
  approval and the signature, a requester that leaves while the prompt is
  up (the program is killed, nothing is signed, the idle timer is not reset
  and the next prompt is asked afresh), one whose approval comes as it
  leaves, one that waits for the user and is answered, a requester watched
  only when there is a prompt to end, and the log lines
  (`crates/kpa/src/frontends/browser/passkeys/`, `crates/kpa/tests/browser.rs`, `crates/kpa/tests/log.rs`).
  And for `confirm`: each value (`"never"` signs with no prompt for each
  algorithm, `"always"` asks every time, `"once"` asks until the user approves
  and then signs with no prompt, a refusal and another authenticator keep
  nothing, an approval is for one passkey of one site, an account picked from
  the prompt keeps it, a lock of its database ends it and another database's
  doesn't, an approval that comes as its database is locked and unlocked is not
  kept); a choice asked whatever each passkey's `confirm` (two accounts, a
  locked database on offer beside a site that never asks, an allow list that
  leaves one); `confirm` after an unlock on demand and a dismissed unlock for
  each value; that a sign-in that asked nothing is no activity and watches no
  requester, and is turned away at the gate; a lock between a silent decision
  and the signature; what a signed sign-in leaves in the database (activity, a
  grant, nothing for a failed signature); and the log lines of a
  sign-in that asked nothing.
  And for a locked database: the cache of hashes (what an unlock writes and
  what it leaves out, its mode, its replacement, a late notification, no
  cache directory, a failed write, what a file that is not a cache reads as
  and the cap on what is read); which databases are offered (the site, the
  allow list, a passkey a candidate is already, an unlock under way, no
  cache, a changed file); the unlock alone, beside a candidate and among
  several databases, and the request going on with that database's passkeys
  alone; a dismissed prompt that is the first question and one that isn't, a
  timeout, a lock, a wrong password, no output, a file that isn't a database
  and a prompt that can't run; a cache that lists a passkey the database has
  lost, and one that lacks one; an unlock started by someone else after the
  offer, and one finished by someone else; the gate read once the unlock has
  its token; a lock while the approval that follows an unlock is up, which
  ends it; and a requester that leaves while the password prompt is up (the
  prompt stays up, the password typed then unlocks the database, and nothing
  more is asked or signed, the requester being said to have left whatever the
  prompt came to), while the Touch ID sheet is up (it ends, and no password
  prompt follows), or before its turn, and one whose prompt is waiting behind
  another and is never shown; an unlock nobody
  answers in time; and a cache that can't be written (the warning, and the
  unlock goes on).
- **A requester leaving** (`crates/kpa/src/transport/`, `crates/kpa/tests/departure.rs`): a
  handler is told when its requester closes the connection, or its end for
  writing, and not before; bytes sent after the request are not a departure
  and don't hide one; the connection closes with the request, not after; a
  handler that never asks starts no watcher; and a requester that can't be
  watched, with the descriptor table full, counts as gone and is logged.
- **Fuzzing**: `browser_request` drives the socket's decoder, and
  `browser_host_frames` the relay with arbitrary stdin bytes.
- **The extension**: `node --test "extension/test/*.test.js"`, with Node's
  built-ins only. The scripts run unmodified in `node:vm` with a small fake
  DOM and a fake `chrome`. They cover the background's requests and answers
  (the origin forms, the two kinds of unreachable, the version mismatch in
  both directions, an unlock that outlives the popup, the sender check, what
  a fill asks of kpa and injects, the origin read again, values never
  returned, a search and a fill from one), the popup's rows, squares,
  numbering, keys and states, its search field and results, the pick that
  carries over (what is kept and for how long, when it is cleared and
  offered, the popup's order and note), the fill's
  focus (the field written last keeps it and isn't blurred, a kind left
  alone keeps it on the last field written, a field the page removes when
  the one before it is blurred is left alone), the badge (the
  content script registered while the setting is on and the permissions
  are held and unregistered otherwise, the counts, who may refresh it),
  the content script, the settings page against fakes (each switch, both
  settings stored before the request, a declined request, the permissions
  kept while one switch is off and given back with the second, both switches in
  each order, the permissions changed in the browser's settings), passkeys:
  the page script in a fake page (which calls go to the relay and which to the
  browser's own `get`, the receiver and arguments the browser gets, the request's
  bytes and the site's id as the page wrote it, options in a shape it reads
  another way, the extensions it serves and their outputs, the credential made
  of an answer, a refusal, an abort, a timeout, the bounded wait for the focus;
  and for a page that waits, the browser's own request made once and at once
  with the script's own signal in the options the page gave, the three ends
  that settle the promise, kpa offered the request a task later and only if it
  hasn't ended, and what of kpa's answers the page is told),
  the relay (which documents it serves: secure, of an origin of their own, with
  no window of another origin above them, allowed by their permissions policy;
  the size it takes; one connection for each request, what it passes on and what
  it takes of an answer, a page that goes, a stop; and for a page that waits,
  the request held with no connection until the page is in front, read as the
  state and never from an event, sent until kpa has answered one for the
  document, a request that ends before an answer or is answered `busy` leaving
  the turn, a site's button taking its place, and nothing told to the page but
  an assertion), the
  background's side (which scripts are registered and when, who may ask, the
  origins, the bound of one request per tab and 500 ms apart, `busy` said before
  anything is asked of the browser, the connection to kpa closed with the
  relay's, `waiting` told to kpa), and the three together, with a browser that
  aborts the first of two conditional requests, as Firefox does, and one that
  refuses the second, at once and late, as Chromium does; and the manifests
  (permissions, optional host permissions exactly `http` and `https`, no content
  script, each icon a PNG of the size it names).
  CI runs them in its `extension` job, which also builds both trees.
- **Finding and filling the fields**, in a flake check (`extension-find`)
  that runs `find.js` and `fill.js` in headless Chromium and Firefox,
  inside the Nix build sandbox, so pages lay out as a user's would. Test
  pages, each of a shape § 5.2 names or turns down (a sign-up form beside a
  login form, sign-up and change-password forms with and without
  `autocomplete` marks, a search box, a newsletter box, hidden forms, a
  covered field, a password slotted under a hidden wrapper and one in a
  frame covered at the field and not at the frame's centre (each beside a
  page like it that is offered, with nested shadow roots, nested, scaled,
  rotated, zoomed, offset-path and scrolled frames), fields drawn by their labels or under a
  `filter` as honest pages do, fields in open and closed shadow roots,
  same-origin and other-origin frames, a login in a frame that loads a second late, a
  login beside SVG icons, a postal code field beside a code field), name
  the fields each must find. The check also verifies the highlight's priority
  and offset, that a second run finds the same, and that giving the page
  the focus back restores its inline styles exactly. Fill pages cover a
  login form, a one-time-code field, a row of six digit fields and one of
  another length, a short `maxlength`, a field hidden or removed after it
  was found, a fill after the highlight had gone, a fill for another
  origin, a tab that moved to another origin before the fill (the
  injection pinned to the old document, and the background's own write, which
  must send a stand-in `kpaFill` in the new document nothing), and a
  same-origin frame. A page tracks its fields' values the way a framework
  does, and each filled field must get `focus`, `input`, `change` and
  `blur` in order, the field written last excepted: it isn't blurred and is
  the page's active element once the fill is done. No other field gets any
  event. Both browsers always run:
  one that doesn't start fails the check. The test's copy of each tree grants the
  optional hosts, standing in for the toolbar click and for the user
  allowing the badge, so that the background registers the content script
  itself, and adds a driver page that injects the shipped scripts; nothing
  test-only is in the shipped files. For every test page the check also
  asks the real content script whether the page has a login form (yes on
  the login pages; no on sign-up, search, newsletter, hidden and covered
  forms), follows a form inserted, revealed and removed late, and reads the
  page's own record of every change made to it: none from the content
  script. The test's tree has passkeys on and a background that answers a
  passkey sign-in itself, with the request it was asked in the user handle, so
  that a page can report what reached kpa. A page asks for a passkey in each
  browser, and the check reads that the page script was there before the page's
  first script, that the credential is the browser's kind (a
  `PublicKeyCredential` with an `AuthenticatorAssertionResponse`, `rawId` an
  `ArrayBuffer`, no own property to list, `toJSON`), that kpa was sent the
  page's request with the origin the browser gives the extension, that a frame
  of the page's origin is served while a frame of another origin, and a frame of
  the page's own inside it, are left to the browser, that a sandboxed document
  (served with a `Content-Security-Policy: sandbox` header, so that its origin is
  opaque whatever its URL says) and, in Chromium, a page whose
  `Permissions-Policy` turns passkeys off are left to the browser too, that a
  frame asking while the page's own request waits is answered `busy` and is the
  browser's, and that a page's abort, its timeout, a navigation away (to a page
  of its origin and to one of another) and a closed tab each end the request
  with kpa, the navigation freeing the tab for its next page. A page that waits
  for a passkey has the browser's own request at once, made once, which the
  test's witness counts. Its request that waits is sent to kpa only once its tab
  is in front: a tab behind the others isn't asked for it, whatever the page
  says of its own visibility and focus. kpa's assertion settles the page's
  promise with the credential and ends the browser's request; a refusal tells
  the page nothing, as the events it can listen to show; a document is answered
  one such request; a second one made without ending the first is answered for
  the one the browser keeps, which is the second in Firefox, which aborts the
  first, and the first in Chromium, which refuses the second; a page's abort
  ends it with kpa and the browser; a request of
  the page's button takes the place of one that waits; and a sandboxed document
  and, in Chromium, one whose policy turns passkeys off are left to the
  browser. In Firefox it runs
  the opt-in too, from the settings page: the shipped tree starts with no host
  granted, and the switches are pressed with the keyboard, each in turn: the
  badge's content script is registered and run in the page already open, and
  passkeys' scripts are registered beside it or alone, and reach only the pages
  loaded after; turning one off keeps the other's scripts, and the hosts go back
  with the second; the open page's content script stops. CI runs the check as a
  step of the `extension` job.
- **End to end**, in a flake check (`browser-e2e`, from
  `nix/browser-e2e-check.nix` and `extension/test/e2e/`): a NixOS VM with a
  real `kpa serve`, run as the user's service so that the host a browser
  starts counts as on the desktop, the package's own host and manifests,
  and the extension's trees as they ship, in headless Chromium and Firefox,
  filling pages the VM serves. Each browser runs a login form, a username
  page then a password page, a code page with one field and with a row of
  digit fields, a frame of the same origin, a frame of another origin (the
  page's own form is filled, and the frame, which reports every event on
  its fields to the server, hears nothing), an `http` page for an `https`
  entry (nothing is listed, and a fill is `not_found`), a fill after the
  page was reloaded (the old document's fill is refused and the reloaded
  page holds nothing), a locked database unlocked from the popup (with the
  prompt's message and data checked and the logins listed and filled
  after), a search that finds an entry with no URL at all (a fill of it
  that isn't marked as from a search is `not_found`, and the marked one
  fills the page), a sign-in over two pages (on a site with two logins,
  the second listing names the first page's pick as `previous`, a pick of it
  writes that login's password, and after it nothing is offered), a passkey
  sign-in from a page's button with the database unlocked (the test's server is
  the site: it issues the challenge and verifies the assertion against the
  passkey it holds, the origin, the hash of the site's id, the flags and the
  signature, and the confirm prompt's message and data are checked), the same
  with the passkey in a database that is locked (an unlock at the desk has left
  the cache of hashes: kpa asks for the password, whose message and data are
  checked, then for the approval, each once, and the site verifies the
  assertion as it does for an unlocked database), a login page that waits for a
  passkey, as it loads (signed in where the site has `autofill` on, with the
  browser's own request made once and ended; left to the browser with no prompt
  where it doesn't; still waiting after a deny, with no second
  prompt; and with the passkey in a locked database), a deny
  (`NotAllowedError`, and the site is given nothing to check), the answer `Use
  another authenticator` (the browser's own `get` is called, nothing is signed),
  a site's id that isn't the page's (kpa answers `site_mismatch`, raises no
  prompt, and the request is the browser's), a site kpa holds no passkey for
  (kpa raises no prompt, and the browser's own `get` is called once), a page
  navigated away from, to a page of its origin and to one of another, which ends
  the prompt (kpa kills the program) and leaves the tab able to sign in again,
  a closed tab that ends the prompt (kpa kills the prompt's program, and nothing
  is signed), and the badge: the count on a login page, in its
  colours; none for a page without a login form, a site kpa has no login
  for, or a locked database, which raises no prompt until it is unlocked
  from the popup; a form that arrives late is found, and the badge goes
  when the tab moves to a page without one. After each fill the field
  written last is the page's active element. The gate is exercised for real:
  the same user's `logins` request through the same host is answered
  `no_display` from the test's shell, outside the desktop, and is answered
  from the user's service manager. What stands in for something:
  - A headless browser can't click the toolbar button or open the popup, so
    a driver page sends the shipped background the messages the popup
    sends, through a hook that answers with the background's own handler.
    The answers are the shipped code's, with the host and `kpa serve`
    behind it. The popup's UI and the background's check that only the
    popup may ask are the Node tests'.
  - The driver page, the hook and the optional hosts, granted as host
    permissions, are in the test's copy of each tree alone. The grant
    stands in for the tab access a click gives and for the user allowing
    the badge in the settings, a prompt a headless browser can't answer
    (the Node tests cover the grant and its revocation with fakes). The
    copy stores no setting for the badge, which counts as on, and its hook
    stores the passkeys setting, which the switch would. The test asserts
    that the shipped trees have no host permission, exactly the optional
    hosts `http://*/*` and `https://*/*`, no declared content script, the
    settings page, no web-accessible resource, no `externally_connectable`
    key, and only the extension's own files.
  - A witness script, which the test's hook registers in the page's own world
    ahead of passkeys' page script, counts the calls of the browser's own
    `get` and keeps the signal of each: the page script keeps the witness as the
    browser's, and calls it for a request it leaves to the browser, and for the
    request of a page that waits. No security key answers that call, so it
    waits. The check that a request kpa answers never reaches the browser's own
    `get` is the same count, and for a page that waits it shows the browser's
    request made once and, once kpa has signed the page in, ended. The
    `extension-find` check registers the same script.
  - The password prompt, the popup's and a passkey sign-in's, is a script that
    writes down what it was asked and answers with a throwaway password. The
    confirm prompt of passkeys is a
    script too, which writes down what it was asked and answers `Allow`,
    `Deny` or nothing until it is killed, as the test says. The pages are plain
    HTTP on
    `*.localhost` names, which a browser resolves to the machine itself;
    there is no TLS.
  - The display session is a console login: logind gives the user a `tty`
    session, which kpa treats as their display session when no graphical
    one exists. A Wayland or X11 session isn't exercised.
  - The host manifests are linked with `systemd.tmpfiles` and
    `environment.etc`, not through the home-manager module.
  - The request from the test's shell goes through a helper that stands in
    for a browser at the host's stdin. It keeps stdin open until it has the
    answer, as a browser does, since a host whose stdin has closed gives its
    request up; a Node test checks that against a host that does.
  - Both browsers in the VM name documents, so the fill's pinning is what is
    exercised; the origin check for a browser without `documentId` isn't,
    and the test says which path it ran.

  CI runs the check in its `browser-e2e` job, which lets the runner's user
  have KVM before Nix is installed. Without KVM the VM boots in software
  and the check takes minutes. The check is Linux's alone: it is a NixOS VM
  with logind's session, and a Mac has no such machine to boot, no packaged
  Chromium to drive, and, on a CI runner, no login session for kpa's gate to
  find the browsers in. On a Mac the browser's manifests are checked by
  `hm-module-browsers` and `register`'s tests, and the rest by hand.
- **The home-manager module**, in a flake check (`hm-module-browsers`,
  `nix/hm-module-check.nix`) that evaluates it against stubbed
  home-manager options, since the flake has no home-manager input: several
  lists of browsers and what each links (both manifests and the extension;
  nothing beyond the config file for none; no extension for Firefox alone;
  each Chromium-based browser in its own directory), that the sources point
  into the package, that both manifests name the package's host and the
  ids of the extension's manifests, and that the assertion fails when the
  service isn't enabled. It shows what the module defines for `home.file`,
  `xdg.configFile` and `xdg.dataFile`, not what home-manager does with
  them when it builds a generation.

## Sources

- [Native messaging (MDN)](https://developer.mozilla.org/en-US/docs/Mozilla/Add-ons/WebExtensions/Native_messaging)
- [Native messaging (Chrome)](https://developer.chrome.com/docs/extensions/develop/concepts/native-messaging)
- [`activeTab` (Chrome)](https://developer.chrome.com/docs/extensions/develop/concepts/activeTab)
- [Signing and distributing an add-on (Firefox Extension Workshop)](https://extensionworkshop.com/documentation/publish/signing-and-distribution-overview/)
- [DOM-based extension clickjacking (Marek Tóth, 2025)](https://marektoth.com/blog/dom-based-extension-clickjacking/)
