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
| Login autofill | Built | 0.7.0: the same extension, and the credential provider extension | 0.8.0: the Autofill service and Credential Manager |
| Passkey sign-in | Built | 0.7.0: the same extension, and the credential provider extension | 0.8.0: Credential Manager |

Windows is out of scope ([`docs/portability.md`](./docs/portability.md)).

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

The browser extension and its host carry over to a Mac, so the first step
brings logins and passkeys in Chromium and Firefox. On a Mac an existing
KeePass client already covers autofill and passkeys across the OS.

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

1.0.0 follows the milestones above and waits for one thing. It has no
design of its own, and its task is in [`TODO.md`](./TODO.md) under the
same name.

- **The browser extension in the stores.** The extension is published on
  the Chrome Web Store and addons.mozilla.org, so it installs and updates
  from there, in place of the unpacked Chromium build and the unlisted
  signed Firefox package that each release attaches.
