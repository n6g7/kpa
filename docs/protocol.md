# kpa — the control protocol

What the CLI and any other client say to `kpa serve` on kpa's own socket.
[`design.md`](./design.md) § Protocol is the summary; this is the reference.
The types are in `src/frontends/control/proto/`, and the SSH agent's socket
speaks a different protocol ([`ssh-agent.md`](./ssh-agent.md)).

## Connections

Line-delimited JSON over `$XDG_RUNTIME_DIR/kpa/sock`, mode `0600`. On a Mac
the socket is `~/Library/Application Support/kpa/sock`, and everything below
holds there unchanged.

**Exactly one request and one response per connection, then the connection
closes.** This is deliberate, not a limitation to work around later:
multiplexing multiple requests over one long-lived connection would need a
request-ID field so responses could be matched back to their requests, plus
ordering and partial-read handling. One-shot connections make that whole
class of problem not exist — "which response is this?" is answered by which
socket it arrived on. Unix-socket connects are cheap enough (no handshake,
no meaningful round-trip cost) that there's no performance reason to keep a
connection open across multiple requests either. A client that wants to
issue several ops just opens several connections.

A request line is capped at 64 KiB and must arrive in full within 5 seconds
in all, however it is paced, and a client has the same 5 seconds in all to
take the response; a line over the cap is answered `malformed_request`, and a
connection that sends nothing, or too slowly, is dropped. Only the daemon's own uid may connect.

## Version

Both requests and responses carry `"v": 3`. On the request side, a mismatch
is rejected rather than negotiated — the daemon's response still carries its
own `v`, which is how the client learns which version the daemon is
actually running without a separate pair of fields for it. This is
deliberate too: rather than engineer backward compatibility, we make skew
impossible to ignore. The daemon holds only a cache of decrypted data, so
restarting it costs one re-unlock.

A new op, or an optional field on an answer (`list`'s `icon`), is additive and
leaves `v` as it is: a client ignores a field it doesn't know, and an older
daemon answers an op it doesn't know with `malformed_request`.

`v` is the *protocol* version, not the build. `status`'s `version` field is
the running daemon's build version (the string `kpa version` prints for the
CLI itself), piggybacked on `status` because it is the one extra thing `kpa
version` needs and `status` is already the no-argument "what's the daemon's
state" round trip. `kpa version` prints both, labelled `client:` and
`server:`, so an upgrade that replaces the binary but leaves the old daemon
running shows up as a mismatch. No daemon reachable (`server: not running`)
and an older daemon that predates the field (`server: unknown (daemon
predates version reporting)`) are reported, not failures: `kpa version`
always exits `0`.

## Requests

```json
{"v":3,"op":"status"}
{"v":3,"op":"unlock","db":"personal"}
{"v":3,"preferred_prompt":"terminal","op":"unlock","db":"personal"}
{"v":3,"op":"lock","db":"personal"}          // db omitted = lock all
{"v":3,"op":"list"}                          // db omitted = all unlocked
{"v":3,"op":"copy","db":"personal","uuid":"…","field":"Password"}
{"v":3,"op":"copy","db":"personal","uuid":"…","field":"totp"}
{"v":3,"op":"ssh_keys"}                     // db omitted = all unlocked
{"v":3,"op":"ssh_keys","db":"personal"}     // the SSH keys the database holds
{"v":3,"op":"ssh_pending"}
{"v":3,"op":"ssh_approve","id":"6f1c0a52-3d8e-4c11-9a4b-0e5d2f7b8a31"}
{"v":3,"op":"ssh_grants"}
{"v":3,"op":"passkeys"}                     // db omitted = all unlocked
{"v":3,"op":"passkeys","db":"personal"}     // the passkeys the database holds
{"v":3,"op":"icons"}                        // db omitted = all unlocked
{"v":3,"op":"icons","db":"personal"}        // the custom icons its entries use
```

No request carries the master password. An `unlock` is asked for it by the
daemon, on screen or on the terminal the request passed.

| Op | What it does | Counts as activity |
|---|---|---|
| `status` | every database's lock state and entry count, and whether a fingerprint would unlock it, the daemon's build version, and whether a `copy` from this requester would land | no |
| `unlock` | asks for the password and unlocks one database | the unlock does |
| `lock` | locks one database, or every database | no |
| `list` | the index of every unlocked database, or of one | yes, for each database read |
| `copy` | puts one field of one entry on the clipboard | yes |
| `ssh_keys` | the SSH keys the unlocked databases hold ([`ssh-agent.md`](./ssh-agent.md) § 6.4) | yes, for each database read |
| `ssh_pending` | the SSH requests refused for want of an approval (§ 6.8) | no |
| `ssh_approve` | approves one of them by its id | no |
| `ssh_grants` | the signature approvals currently granted (§ 6.8) | no |
| `passkeys` | the passkeys the unlocked databases hold | no |
| `icons` | the custom icons the entries `list` names (§ Icons) | yes, for each database read |

An `icons` has no `no_display` check: that is `copy`'s alone.

A `list`, `ssh_keys`, `passkeys` or `icons` for every database reads each one under its
own guard of the core, one after another, so a lock can land between two of
them. A stale database fails the whole request, naming the first one; any stale
ones after it are locked too.

**A request may pass one terminal.** Any request may attach one file
descriptor, as `SCM_RIGHTS` ancillary data on the `sendmsg` that sends its
line. The JSON declares nothing. The daemon refuses a request with more than
one descriptor, or with one that isn't a terminal (`isatty`), as
`malformed_request`; a request with none has no terminal, which is fine. Only
`unlock` can ask, and `kpa unlock` is the only command that passes its
controlling terminal ([`headless.md`](./headless.md) § 4).

**Where an `unlock` asks.** On screen when the requester is on the desktop
and the screen isn't known to be locked, otherwise on the passed terminal. A
top-level `preferred_prompt` beside `v` and `op` names a place instead:
`"terminal"` (`kpa unlock --tty`) asks on the terminal even where the daemon
could ask on screen, and `"screen"` asks on screen or nowhere, never on the
terminal. The daemon answers `no_prompt` when it has nowhere to ask
([`headless.md`](./headless.md) §§ 3 and 4).

### `copy`'s `field`

`field` is one of the names `list`'s `fields` array gives for that entry, and
it is matched exactly, case included: `Password` is not `password`. Any
string is accepted, and one the entry doesn't offer fails with `field_empty`,
the same as an empty or absent field.

What an entry offers is worked out from the entry when the request arrives,
the same way `list` does it:

- **Every field it stores that has a non-empty value, by its exact KeePass
  key.** The standard keys (`UserName`, `Password`, `URL`, `Notes`) are keys
  like any other, and so is whatever else the entry holds: `PASSWORD`,
  `api-key`, `custom:x`. A key is only ever what it is spelled, so no key
  can stand in for another field.
- **`totp`, when the entry has a seed (an `otp` or a `TimeOtp-Secret*`
  field):** the current code made from it. The name is the code's alone: a field stored under exactly
  `totp` is not offered and cannot be copied. `TOTP` and `Totp` are keys of
  their own and are offered like any other.
- **Never `Title`.** The title is the entry's name, not something `copy`
  serves; `Title` fails with `field_empty`. A field stored under `title` is a
  key of its own.

**The seed fields.** The entry's `otp` field and its `TimeOtp-Secret`,
`TimeOtp-Secret-Hex`, `TimeOtp-Secret-Base32` and `TimeOtp-Secret-Base64`
fields (KeePass 2.x's built-in TOTP) hold the TOTP seed, so none is ever
offered: `copy` serves only the code made from it, as `totp`. Each fails with
`field_empty`, and `list` never names it. A field keyed `OTP` or
`timeotp-secret-base32` is a different field and is offered like any other,
and so are `TimeOtp-Length`, `TimeOtp-Period` and `TimeOtp-Algorithm`, which
only say how the code is made. An entry with several seeds makes its code from
`otp`, else from the first of base32, hex, base64 and text.

**A passkey's private key.** The entry's `KPEX_PASSKEY_PRIVATE_KEY_PEM` field
holds a passkey's private key, so it is never offered either: `copy` fails with
`field_empty` for it and `list` never names it, in every database, whether or
not the database serves passkeys. A field keyed `kpex_passkey_private_key_pem`
is a different field and is offered like any other. The entry's other passkey
fields (the site id, the credential id, the user handle, the username) are
ordinary fields.

## Responses

```json
{"ok":true,"v":3,"databases":[{"name":"personal","locked":false,"entries":341},
                              {"name":"work","locked":true,
                               "quick_unlock":{"expires_in":27000}}],
                "version":"1.2.3","can_copy":true}

{"ok":true,"v":3,"entries":[{"db":"personal","uuid":"…","title":"GitHub",
                             "username":"alice","url":"https://github.com",
                             "group":"Dev",
                             "fields":["UserName","Password","totp","PASSWORD"],
                             "icon":{"custom":"3f2b9c1e-6a47-4d0e-8b15-7c9e2a4d5f60"}}]}

{"ok":true,"v":3,"icons":[{"db":"personal","id":"3f2b9c1e-6a47-4d0e-8b15-7c9e2a4d5f60",
                           "mime":"image/png","data":"iVBORw0KGgo…"}]}

{"ok":true,"v":3,"copied":"Password","expires_in":30}

{"ok":true,"v":3,"keys":[{"db":"personal","type":"ssh-ed25519",
                          "fingerprint":"SHA256:…","title":"Deploy",
                          "attachment":"id_ed25519"}],
                "skipped":[{"db":"personal","title":"Old","attachment":"id_rsa",
                            "reason":"PEM format; …"}],
                "locked":["work"]}

{"ok":true,"v":3,"passkeys":[{"db":"personal","entry":"…","site":"github.com",
                              "account":"alice","title":"GitHub","algorithm":"ES256",
                              "confirm":"always","autofill":false}],
                "skipped":[{"db":"personal","entry":"…","title":"Old forum",
                            "reason":"an algorithm kpa doesn't sign with"}],
                "not_served":["work"],
                "locked":["archive"],
                "at_last_unlock":{"archive":3}}

{"ok":false,"v":3,"error":"locked","db":"personal"}
{"ok":false,"v":3,"error":"unlock_in_progress","db":"personal"}
{"ok":false,"v":3,"error":"stale","db":"personal","detail":"database changed on disk"}
{"ok":false,"v":3,"error":"no_prompt","detail":"no screen or terminal to prompt on"}
{"ok":false,"v":3,"error":"no_display","detail":"no active, unlocked display session for the requester to paste into"}

{"ok":false,"v":3,"error":"version_mismatch","detail":"client sent v1; this daemon speaks v3"}
```

The last one is the version-skew rejection: the client sent `"v":1`, the
daemon is actually on `3`, and its own `v` in the response is what makes that
visible — no extra `client_v` and `daemon_v` fields needed.

`ssh_pending` lists, for each pending request, its id, `refused_at` (when it
was last refused, in Unix seconds, from which a client works out the age),
the `scope` the approval covers, `remember` (whether approving grants the
scope until lock) and the `request` that was refused; the shape is in
[`ssh-agent.md`](./ssh-agent.md) § 6.8. A host in the `scope` (`destination`,
`forwarding_host`) is an object, `{"fingerprint": "SHA256:…", "name": "…"}`,
whose `name` is there when the daemon found one. `ssh_approve` answers
`{"ok":true,"v":3}`. `ssh_grants` answers `{"ok":true,"v":3,"grants":[…]}`,
each grant as `ssh-agent.md` § 6.8 shows it; like `ssh_pending` it has no
failure, and nothing is logged for it.

`status`'s `quick_unlock`, in a database's entry, is there only while a
fingerprint would open the sealed password of that database now, locked or not (macOS, a database that sets
`quick_unlock_ttl`, [`design.md`](./design.md) § Unlocking): an object whose
`expires_in` is the seconds the TTL has left. It is absent when there is no
sealed password, the TTL has run out or the user has just cancelled the sheet,
and a client that doesn't know it ignores it, as any optional field
(§ Version). No request carries a password.

`status`'s `can_copy` is `true` when a `copy` from the requester that asked
would be offered on the clipboard, and `false` when it would fail with
`no_display` ([`headless.md`](./headless.md) § 5). It is the answer of the
check `copy` runs, asked of the same requester and display session, and so is
the one field of `status` that differs by requester. It is advisory: it says
nothing of the database being unlocked or of the entry's field, and `copy`
decides again when it runs, so a display session that locks in between still
fails the copy. `kpa pick` reads it to stop before it lists anything
([`design.md`](./design.md) § The picker).

### Errors

An error response carries `error` (one of the codes below), usually the `db`
it is about, and sometimes a `detail` for a person. A `detail` is never
derived from a database file's contents.

| `error` | When |
|---|---|
| `version_mismatch` | the request's `v` isn't the daemon's |
| `malformed_request` | not JSON of a shape the daemon knows, an oversized line, bad descriptors |
| `unknown_db` | the name isn't configured |
| `locked` | the database is locked: asked of by `list`, `copy`, `ssh_keys`, `passkeys` or `icons`, or a `lock` ended this `unlock` while it prompted or derived (the lock wins: what the unlock opened is discarded, and a prompt still open is killed) |
| `stale` | the file changed on disk after it was unlocked, or while it was read; the database is dropped, unlock again |
| `unlock_in_progress` | an `unlock` of the same database is already prompting; refused, not queued |
| `no_prompt` | an `unlock` has nowhere to ask: no screen the request may be asked on, no terminal passed; names no database |
| `prompt_cancelled` | the prompt ended without a password: dismissed, timed out, the terminal hung up or the requester left |
| `wrong_credentials` | the password or keyfile didn't open the file |
| `not_found` | the file or its keyfile isn't where the config says |
| `corrupt` | the file isn't a database kpa can read: malformed, a format kpa doesn't read (only KDBX3 and KDBX4 are), a database file or keyfile that is not a regular file or is larger than kpa reads (128 MiB, a keyfile 16 MiB), or a header that asks for more key derivation than kpa runs; `detail` says which for all but the first |
| `io` | the file couldn't be read, the prompt couldn't be shown, or the clipboard couldn't take a secret (`detail` says which) |
| `unknown_uuid` | `copy`'s uuid names no entry |
| `field_empty` | `copy`'s `field` is not a name the entry offers: absent, empty, `Title`, a seed field, a passkey's private key, or no such field |
| `no_display` | `copy` has no clipboard to put a secret on: the requester isn't on the desktop, or the display session isn't active and unlocked ([`headless.md`](./headless.md) § 5) |
| `not_pending` | `ssh_approve` names no pending request: it expired or a lock dropped it |

An `unlock` is refused in this order: `unknown_db`, then `unlock_in_progress`
(the claim on the database's one unlock is taken before anything else is
decided), then `no_prompt`. `no_display` is `copy`'s, `no_prompt` is
`unlock`'s.

On the terminal the daemon writes the prompt's message with echo off and
reads one line, so the master password goes from the user's keyboard to the
daemon without crossing the socket or passing through the CLI. Like a screen
prompt, any lock ends it, `password_prompt_timeout` applies, and so does the
requester closing its connection. It doesn't wait in the screen prompt
queue, and each database still allows one unlock at a time. The terminal is
put back when the last prompt on it ends. `kpa unlock` waits for the daemon
to close the connection after `^C`, so the daemon has put the terminal back
before the shell takes it, unless another prompt is still up on it
([`headless.md`](./headless.md) § 4).

## What `list` returns

**`list` never returns secrets** — it is an index. That holds for any field
the user marked protected in their KeePass client, not just `Password`: a
protected `Title`, `UserName` or `URL` is omitted, not de-protected —
protection is a property of the field, not of which field name it happens to
be. An empty `Title`, `UserName` or `URL` is omitted like an absent one. A
field counts as protected when its XML carries `Protected="True"` or
`ProtectInMemory="True"`. The pinned `keepass` crate (0.18.9) reads only
`Protected`, so until it reads `ProtectInMemory` too, `list` can return a
field that carries only that marker; the threat model (A-2, G-3) records this
as a known gap. The launcher does its own fuzzy matching; kpa stays dumb and
returns everything else.

**`fields` is the one exception, because it carries names, never values.**
Each entry's `fields` array names every field `copy` can be asked for on it,
spelled exactly as `copy` takes them: the standard fields present and
non-empty in the order `UserName`, `Password`, `URL`, `Notes`, then `totp`
when the entry has a seed, then every other stored key, sorted (`keepass`'s
own field storage is an unordered map, so the database's own field order
isn't recoverable). It never holds `Title` or a seed field. Protectedness never
hides a field's *name* here, unlike `title`, `username` and `url`: a
protected `Password` still lists `Password`. `fields` is omitted from the
wire when empty, like the other optional fields.

`ssh_keys` is `list` for SSH keys. Like `list`, a request with no `db` covers
every unlocked database, and each key and skipped attachment says which
database it is in: a key two databases hold is reported once for each.
`locked` names the databases such a request could not scan, and is left out
when there are none. A request that names a locked database fails with
`locked` instead, as it does with `unknown_db` or `stale`; it never answers
from the key cache. Like `list`, it returns entry titles to the caller and
keeps them out of the daemon's log.

`passkeys` is `ssh_keys` for passkeys, read the same way: a request with no `db`
covers every unlocked database, each passkey and skipped entry says which
database it is in, `locked` names the databases such a request could not scan,
and one that names a locked database fails with `locked`. `not_served` names the
databases whose passkeys are in the answer but that don't set `serve_passkeys`,
which kpa therefore doesn't sign in with; it is left out when there are none.
`at_last_unlock` says, for each of the `locked` databases that set
`serve_passkeys` and have a cache of hashes ([`browser.md`](./browser.md)
§ 7.6), how many passkeys it held at its last unlock, and is left out when
there are none: a locked database that doesn't serve passkeys, or has no cache,
has no count, and one that held none has a count of 0. A count is all that is
said of them. Each passkey has a `confirm`, how a sign-in with it is approved:
`always`, `once` or `never`, from its site's `[[database.passkey]]` in its
database ([`browser.md`](./browser.md) § 8), else `always`; for a database
that doesn't set `serve_passkeys`, which no override can name, it is `always`.
A report without one reads as `always`. Each passkey also has an `autofill`:
whether a page of its site that waits for a passkey is answered by it, from its
site's `[[database.passkey]]` in its database, or the database's
`autofill_passkeys` where there is none or it sets none
([`browser.md`](./browser.md) § 8), else `false`, which is also what a database
that doesn't set `serve_passkeys`, and a report without one, say. Like `list`,
it returns titles to the caller and keeps them out of the daemon's log. Unlike
`list` and `ssh_keys`, it is not activity: listing passkeys doesn't keep a
database unlocked.

A passkey is what a KeePass client stores on an entry, which may be a login too:
a `KPEX_PASSKEY_RELYING_PARTY` (the site's id, such as `github.com`), a
`KPEX_PASSKEY_CREDENTIAL_ID` (or the older `KPEX_PASSKEY_GENERATED_USER_ID`, which
an entry that has it uses instead), a `KPEX_PASSKEY_USER_HANDLE` and a
`KPEX_PASSKEY_PRIVATE_KEY_PEM`, each with a value. Only current entries are read:
none in the recycle bin or in history. Each passkey has:

- `entry`, the entry's uuid, which `list` gives;
- `site`, the site's id, left out when the user marked it protected, as `list`
  leaves out a protected title;
- `account`, the passkey's username (`KPEX_PASSKEY_USERNAME`, or the older
  `KPXC_PASSKEY_USERNAME`), else the entry's username, else its title, the first
  the user didn't mark protected, else the entry's uuid;
- `title`, the entry's, left out when it has none or the user marked it
  protected;
- `algorithm`, which the private key signs with: `ES256`, `EdDSA` or `RS256`.

An entry that holds a passkey kpa can't use is a skipped entry, with its `entry`,
its `title` (as above) and a `reason` in words: a site id that isn't a host name
(in lower case, with no dot at the end) or is an IP address, a credential id or user handle that isn't base64 or is over
WebAuthn's 1023 and 64 bytes, a private key that isn't PKCS#8 that parses or is
too large to read, an algorithm other than those three, or an RSA key of under
2048 bits. The answer never holds a credential id, a user handle or a key.

## Icons

**`list`'s `icon`.** An entry's `icon` is `{"standard": n}`, for one of
KeePass's own icons, numbered 1 to 68 and drawn by the client, or `{"custom":
"<uuid>"}`, for an image the database holds, which `icons` serves under that
id. It is left out when:

- the entry has none, or has the default key (standard 0), which a client
  draws as its own key glyph;
- the entry's title or URL is protected. A favicon names its site, and would
  reveal one the user chose to hide, so a protected title or URL takes the
  icon with it, as it takes its own value;
- the entry's custom icon fails the checks below. KeePass keeps no standard
  number beside a custom icon, so there is none to fall back to.

`list` never names a custom icon the database lacks: an entry whose custom
icon is missing has its standard number instead.

**`icons`.** `{"v":3,"op":"icons"}` covers every unlocked database and
`{"v":3,"op":"icons","db":"personal"}` one. It reads databases as `list` does:
a locked database is skipped without a `db` and fails with `locked` when named,
an unknown name fails with `unknown_db`, a stale one with `stale`, and each
database read counts as activity. The answer holds each custom icon that an
`icon` of the entries `list` would give names, once per database, in the
order the entries come, as `db`, `id`, `mime` and `data`, the image's bytes
in standard base64. An icon no entry names is not sent. The browser socket has
no `icons`.

The answer holds at most 4 MiB of base64 in all, however many entries and
databases there are: a database file stores icons compressed, so its size says
little of what the icons come to. An icon costs the budget once per database,
however many entries name it. One that doesn't fit is left out of `icons` and
named in `left_out`, a list of `db` and `id`, which the answer leaves out when
it is empty; a smaller icon after it can still fit. So an icon an entry's
`icon` names is in `icons` or in `left_out`, and one that is in neither is not
served at all. `list` names an icon whether or not `icons` serves it. Asking
for one database with `db` spends a budget of its own, but a database whose
icons come to more than 4 MiB leaves some out however it is asked, so a client
doesn't ask again expecting `left_out` to empty.

**Checks.** Entries can be written by other people, so an image is sent, and
named by `list`, only if it is:

- a PNG, JPEG or GIF, told by its magic bytes (`mime` comes from them): SVG
  and anything else is left out, so no markup reaches a launcher;
- at most 64 KiB;
- at most 256 by 256 pixels, read from the PNG's IHDR chunk, the GIF's logical
  screen and the JPEG's first start-of-frame segment, which the check looks
  for in at most 256 steps (each segment hopped over and each `0xFF` fill byte
  counts as one), so the check's cost doesn't depend on what the image holds. A
  header cut short, a frame header past that walk, or a side of zero, fails the
  check.

`kpa icons [db]` prints the answer as `kpa list` prints its own: the daemon's
response line.

## CLI output

The protocol is what the CLI speaks; what it prints is a separate choice. A
subcommand with a text output (`kpa status`, `kpa ssh keys`, `kpa ssh
pending`, `kpa passkeys`) renders the response for a person, with every string
the database or the requester supplied escaped (threat model T-13). `kpa status`
colours its lines where stdout is a terminal that can show it (not with
`NO_COLOR` set, nor `TERM=dumb`); the colour codes are the only escape
sequences it prints. A database with a quick unlock says so on its line, as
`quick unlock until 14:32`, with the weekday when the end is not today, and
with the date from a week away (`29 Dec 14:32`). `--json`, a flag every client
subcommand takes, prints the daemon's response line instead, so a script keeps
a stable shape whatever text a command grows. The subcommands without a text
output yet print the response line with or without it. Because the protocol is
plain lines, it stays hand-debuggable with `socat`:

```sh
echo '{"v":3,"op":"status"}' | socat - UNIX-CONNECT:"$XDG_RUNTIME_DIR/kpa/sock"
# on a Mac: UNIX-CONNECT:"$HOME/Library/Application Support/kpa/sock"
```
