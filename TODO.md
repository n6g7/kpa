# TODO

## Open

Grouped by the milestones in [`ROADMAP.md`](./ROADMAP.md), in order. Each milestone gets its design written before its implementation.

### 0.5.0: Login autofill in browsers

- [x] Design: the browser extension and its native messaging host, per `docs/browser.md`
- [x] The browser socket, the native messaging host and `kpa browser register`
- [x] The extension: finding a page's fields, filling them, and unlocking a database from its popup
- [x] The extension's packages on each release, the Nix package and home-manager module that install it, and the end-to-end test in Chromium and Firefox
- [x] Security audit of the browser surface, against `docs/threat-model.md`

### 0.6.0: Passkey sign-in on Linux

- [ ] Design: an emulated security key, per `docs/passkeys.md` (in review)

### 0.7.0: macOS

- [ ] Design: the macOS side of each seam in `docs/portability.md`
- [ ] Design: autofill and passkeys through a credential provider extension

### 0.8.0: Android

- [ ] Design: the app, its fill service and its credential service, per `docs/android.md` (in review)
- [ ] Split the crate into a workspace: `kpa-core`, `kpa` and `kpa-android`
- [ ] `databases` reads through a `Source`, with the file source in `kpa-core`
- [ ] `kpa-android`: the document source, the exported API, and the Gradle project that builds the app
- [ ] The app: databases and their documents, unlock, lock, quick unlock
- [ ] The fill service
- [ ] The credential service: passwords, then passkeys
- [ ] CI: emulator tests, and a signed APK on each release
- [ ] Threat model: cover the Android app (`docs/android.md` § 10)

### 1.0.0

- [ ] List the browser extension on the Chrome Web Store and addons.mozilla.org, so it installs and updates from there

### Unscheduled

- [ ] Triage the low and informational findings of the final security audit
- [ ] Document assumptions (Linux only, logind, etc)
- [ ] A desktop notification on each `copy` and SSH signature, so a read you didn't make gets noticed (`docs/threat-model.md` T-16)
- [ ] YubiKey challenge-response as a vault credential, without reusing the key's PIN as one
- [ ] A browser autofill menu under a page's login fields, defended against clickjacking (`docs/browser.md` § 3)
- [ ] Filling login forms in frames of another origin than the page's, which needs a host permission per site
- [ ] Choosing the fields by hand on a page the browser extension reads wrong, remembered per site (`docs/browser.md` § 5.2)
- [ ] Flatpak and Snap browsers: Firefox 157 and later start a host outside the sandbox through `xdg-native-messaging-proxy`; another route is a static host copied into the browser's sandbox, with a grant of the browser socket alone
- [ ] Fill HTTP authentication dialogs from the browser extension
- [ ] Refactor the other existing commands to use the new output/reply system
- [ ] Consider PGP agent support
- [ ] Passkey support via credentialsd, once it has a provider interface a password manager can implement
- [ ] An SSH agent on Android, for the clients that can use another app's keys: Termux through a bridge serving `SSH_AUTH_SOCK` (as OkcAgent does), and the OpenIntents SSH Authentication API (TermBot, Android Password Store)

## Done

- [x] Fix `cargo run -- ...` rebuilding on each run in git worktrees
- [x] Add release-please, similar to https://github.com/n6g7/fin/blob/main/.github/workflows/release.yml
- [x] Flake module to make installing easy
- [x] Better logging
- [x] `kpa version` prints the commit used when not a tagged release
- [x] `kpa version` reports the server's version too, and `kpa serve` prints its version on start
- [x] One more security audit
- [x] Fix the high and medium findings from the latest security audit
- [x] `kpa list` returns a list of copyable fields for each entry
- [x] Triage the low and informational findings from the latest security audit
- [x] Support headless use (no window manager or GUI), per `docs/headless.md`
  - [x] Prompt safety nets: prompt timeout, a lock kills open prompts, no prompt while the screen is locked
  - [x] Zeroizing request buffer
  - [x] Origin classifier
  - [x] Terminal unlock
  - [x] Copy gated on origin and the desk's state
- [x] `kpa pick`, a terminal entry picker over fzf, per `docs/design.md` § The picker
  - [x] `status` reports `can_copy`, whether a `copy` from the requester would land
  - [x] The `pick` subcommand
  - [x] home-manager module: kpa on `PATH`, and an optional shell key binding for `kpa pick`
- [x] SSH agent, per `docs/ssh-agent.md`
  - [x] Local agent: discovery, key cache, on-screen approvals, `kpa ssh keys`, session wiring
  - [x] Unlock on demand, and `kpa ssh approve` for requests from outside the desktop
  - [x] Forwarding with per-session approvals
  - [x] Final security audit of all of kpa, the core rewrite included
  - [x] Threat model: cover the agent's prompt data, host naming through `known_hosts` and certificates, and the forwarding chain
  - [x] Fix the high and medium findings of the final security audit
- [x] `Cargo.toml` and `fuzz/Cargo.toml` use the released `ssh-key` 0.7.0
- [x] A nicer browser extension popup, with square corners
- [x] More and better keyboard shortcuts in the browser extension popup
- [x] A search bar in the browser extension popup, for logins with no URL field or the wrong one
- [x] A browser extension icon that changes with the page's matches: a count badge
