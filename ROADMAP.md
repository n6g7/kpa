# Roadmap

The milestones kpa works toward, in order. The first one not yet shipped is
the current one. Each gets its design written in `docs/` before its
implementation starts, and its tasks are listed in [`TODO.md`](./TODO.md)
under the same name.

Each milestone before 1.0.0 is one minor release. The numbers are
tentative: a patch release can come between two milestones, and a change
of order or scope moves them.

Every milestone keeps kpa read-only (`docs/design.md` § Scope). Creating a
passkey, saving a new login or editing an entry happens in a KeePass client
over the same file.

## Where each capability lands

| Capability | Linux | macOS | Android |
|---|---|---|---|
| Search and copy: the CLI, `kpa pick`, the tray | Built | 0.7.0 | Not planned: autofill covers it |
| SSH agent | Built | 0.7.0 | Unscheduled: few SSH clients there use another app's keys |
| Login autofill | 0.5.0: a browser extension | 0.7.0: the same extension | 0.8.0: the Autofill service and Credential Manager |
| Passkey sign-in | 0.6.0: an emulated security key | 0.7.0: the browser extension | 0.8.0: Credential Manager |

Windows is out of scope ([`docs/portability.md`](./docs/portability.md)).

## 0.5.0: Login autofill in browsers

A browser extension for Chromium and Firefox, and the native messaging host
it starts, which relays to kpa's browser socket. The extension fills
usernames, passwords and TOTP codes into a site's login form, from the
entries whose URL matches the page. Design: [`docs/browser.md`](./docs/browser.md).
The code is done.

- **Gate:** met. The security audit of the browser surface against
  [`docs/threat-model.md`](./docs/threat-model.md) has run, and its high and
  medium findings are fixed.
- **Why an extension:** desktop browsers on Linux take no outside password
  provider. Their own password managers keep their own stores, and the
  routes below the browser (the emulated key, `credentialsd`) carry
  passkeys, never passwords.
- **Passwords only.** Passkeys come with the emulated key (0.6.0).
- **Scope:** `docs/design.md` § Scope covers the extension's logins. Saving
  a login stays out: kpa stays read-only.
- **No store listings.** Chromium-based browsers load the extension
  unpacked, and Firefox installs an unlisted package Mozilla has signed,
  attached to each release. Listings on the Chrome Web Store and
  addons.mozilla.org wait for 1.0.0.
- **Unsandboxed browsers only.** Flatpak and Snap browsers are unscheduled.
- The extension and host follow [`docs/portability.md`](./docs/portability.md),
  so they carry over to macOS.

## 0.6.0: Passkey sign-in on Linux

kpa signs in to websites with the passkeys stored in its databases, as an
emulated USB security key that unmodified Chromium and Firefox use. Design:
`docs/passkeys.md`, in review on
[#45](https://github.com/n6g7/kpa/pull/45).

- Sign-in only, following the SSH agent's rules: a database opts in, every
  use is approved on screen, a locked database is unlocked on demand.
- The browser shows its security-key dialog. Passkey autofill under a
  username field is out of reach for a USB key.
- Linux only: the key is created through `/dev/uhid`.

## 0.7.0: macOS

kpa on a Mac: `kpa serve` as a launchd agent, the CLI and `kpa pick`, the
clipboard, prompts, auto-lock, the menu bar icon, the SSH agent and the
browser extension's host. Each seam in
[`docs/portability.md`](./docs/portability.md) gets its macOS side.
Design: `docs/macos.md`, in review on
[#211](https://github.com/n6g7/kpa/pull/211).

- **Logins and passkeys in Firefox and the Chromium-based browsers**,
  through the browser extension, as on Linux.
- **Prompts are programs**, as on Linux, and an approval is a fingerprint
  where the Mac has Touch ID.
- **Built from source**, with `cargo` or Nix. Nothing needs Apple's
  signature or a developer account.
- **No Safari, and no autofill in native apps.** Both take credentials
  only from a credential provider extension, which needs a signed app
  bundle, a paid Apple Developer Program membership, and an index of
  sites and usernames kept on disk outside the database.

## 0.8.0: Android

A read-only kpa app on the same Rust core. It serves logins to other apps
through the Autofill service and Credential Manager, and passkey sign-in
through Credential Manager. Design: `docs/android.md`, in review on
[#139](https://github.com/n6g7/kpa/pull/139).

- **No SSH agent.** Most Android SSH clients keep their own keys. Two
  routes reach those that don't: a bridge inside Termux that serves
  `SSH_AUTH_SOCK`, as OkcAgent does for OpenKeychain, and the OpenIntents
  SSH Authentication API, which TermBot uses. An agent over them is
  unscheduled ([`TODO.md`](./TODO.md)).
- **Its design settles:** how the app reads a database file another app
  syncs, how it unlocks and locks, and which parts of the core it shares.

## 1.0.0

1.0.0 follows the milestones above and waits for two things. It has no
design of its own, and its tasks are in [`TODO.md`](./TODO.md) under the
same name.

- **The browser extension in the stores.** The extension is published on
  the Chrome Web Store and addons.mozilla.org, so it installs and updates
  from there, in place of the unpacked Chromium build and the unlisted
  signed Firefox package that each release attaches.
- **Example prompt integrations, on Linux and macOS.** kpa runs any
  program that keeps the prompt contract (`docs/design.md`
  § Configuration and logging). The docs show working examples of the
  unlock and confirm prompts with programs people already use on each
  OS, none of which kpa requires.
