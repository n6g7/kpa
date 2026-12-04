# Roadmap

The milestones kpa works toward, in order. The first one not yet shipped is
the current one. Each gets its design written in `docs/` before its
implementation starts, and its tasks are listed in [`TODO.md`](./TODO.md)
under the same name.

Each milestone is one minor release. The numbers are tentative: a patch
release can come between two milestones, and a change of order or scope
moves them.

Every milestone keeps kpa read-only (`docs/design.md` § Scope). Creating a
passkey, saving a new login or editing an entry happens in a KeePass client
over the same file.

## Where each capability lands

| Capability | Linux | macOS | Android |
|---|---|---|---|
| Search and copy: the CLI, `kpa pick`, the tray | Built | 0.7.0 | Not planned: autofill covers it |
| SSH agent | Built, ships in 0.4.0 | 0.7.0 | Unscheduled: few SSH clients there use another app's keys |
| Login autofill | 0.5.0: a browser extension | 0.7.0: the same extension, and the credential provider extension | 0.8.0: the Autofill service and Credential Manager |
| Passkey sign-in | 0.6.0: the same browser extension | 0.7.0: the same extension, and the credential provider extension | 0.8.0: Credential Manager |

Windows is out of scope ([`docs/portability.md`](./docs/portability.md)).

## 0.4.0: SSH agent

The SSH agent ([`docs/ssh-agent.md`](./docs/ssh-agent.md)), `kpa pick`
and everything else merged since 0.3.0. The code is done.

- **Gate:** a security audit of all of kpa against
  [`docs/threat-model.md`](./docs/threat-model.md), with its high and medium
  findings fixed, and the threat model covering the agent.
- **`ssh-key` 0.7.0:** kpa pins `=0.7.0-rc.12`. The release takes `ssh-key`
  0.7.0 if it is out by the time the audit is done; otherwise it ships on
  the release candidate, and the move to `ssh-key` 0.7.0 is kpa 0.4.1. kpa is a
  binary built from its committed `Cargo.lock`, so an exact pin on a
  release candidate affects no one else's build.

## 0.5.0: Login autofill in browsers

A browser extension for Chromium and Firefox, and the native messaging host
it starts, which talks to kpa's socket. The extension fills usernames,
passwords and TOTP codes into a site's login form, from the entries whose
URL matches the page.

- **Why an extension:** desktop browsers on Linux take no outside password
  provider. Their own password managers keep their own stores, and the
  routes below the browser (an emulated security key, `credentialsd`) carry
  passkeys, never passwords.
- **Logins first.** Passkeys come through the same extension in 0.6.0, for
  a user who turns them on: they need a script in every page, which logins
  don't (`docs/passkeys.md` § 3).
- **Scope:** `docs/design.md` § Scope lists a browser backend under *Is
  not*. This milestone's design changes that.
- **Its design settles:** how a page matches entries, what a fill asks of
  the user, how the extension is distributed (the Chrome Web Store, and
  addons.mozilla.org signing for Firefox), how the home-manager module
  installs the host for each browser, and sandboxed (Flatpak, Snap)
  browsers.
- The extension and host follow [`docs/portability.md`](./docs/portability.md),
  so they carry over to macOS.

## 0.6.0: Passkey sign-in on Linux

kpa signs in to websites with the passkeys stored in its databases, through
the browser extension of 0.5.0. Its page script takes a page's passkey
requests, hands kpa those it has a passkey for over the browser socket,
and leaves every other one to the browser. Design: `docs/passkeys.md`, in review on
[#45](https://github.com/n6g7/kpa/pull/45).

- Sign-in only, following the SSH agent's rules: a database opts in, every
  use is approved on screen, a locked database is unlocked on demand.
- Off until the user turns passkeys on in the extension's popup, which
  then asks the browser for access to every site. Filling logins needs
  none.
- A page that waits for a passkey to be picked gets one from the popup,
  where the site's passkeys are listed above its logins.
- Hardware keys, phones and the browser's own passkeys keep working
  through the browser's own dialog.
- Nothing from the system: no device, group or kernel module.

## 0.7.0: macOS

In two steps:

1. **kpa on a Mac:** `kpa serve` as a launchd agent, the CLI and `kpa
   pick`, the clipboard, prompts, auto-lock, the tray, the SSH agent and
   the browser extension's host. Each seam in
   [`docs/portability.md`](./docs/portability.md) gets its macOS side.
2. **Autofill and passkeys across the OS**, through a credential provider
   extension (AuthenticationServices), which Safari and native apps use.
   It needs a signed app bundle and a paid Apple Developer Program
   membership.

The milestone comes after the browser work because the extension and its
host carry over, with logins and passkeys in Chromium and Firefox, and on
a Mac an existing KeePass client already covers autofill and passkeys.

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
