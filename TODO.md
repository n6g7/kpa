# TODO

## Open

Grouped by the milestones in [`ROADMAP.md`](./ROADMAP.md), in order. Each milestone gets its design written before its implementation.

### 0.8.0: Android

- [ ] Design: the app, its fill service and its credential service, per `docs/android.md` (in review)
- [x] `databases` and `passkeys` take settings of their own, not `config`'s and `paths`'
- [x] `databases` reads through a `Source`, with the file source beside it
- [x] Quick unlock's store below `prompt`: `password_cache` takes the prompt queue's turn from the code that calls it and seals through an `Enclave` another crate can implement, so it moves to `kpa-core` with `lock_cause`
- [x] Split the crate into a workspace under `crates/`: `kpa-core`, `kpa` and `kpa-android`, with Android sides for `clock` and `log`, and release-please, the Nix package, the Mac's app bundle and CI reading the workspace
- [x] The dev shell (`nix develop .#android`) and `android/dev`: the emulator, its test setup, and the dev build on a phone
- [ ] `kpa-android`: the document source, the exported API, and the Gradle project that builds the app's three builds
- [ ] The app: databases and their documents, unlock, lock, and each lock's cause
- [ ] On Android, a change of the app's settings (a database added or removed, a file picked again, what a database serves, the idle timeout) keeps the databases it doesn't touch unlocked: `kpa-core`'s `Databases` needs to change its set of databases without a rebuild, and the app's `session` builds a new one and locks the old today
- [ ] Quick unlock on Android: the Keystore seal, the biometric dialog before the password field, and its record across process ends
- [ ] The fill service, and a check of whether the app it fills can end kpa's request screen, which Android starts from that app's window, while the user types the password (`docs/threat-model.md` G-5.10)
- [ ] The credential service: passwords, then passkeys for listed browsers, then for the apps an entry names
- [ ] CI: emulator tests, the check that no build asks for the network, and a signed APK that `publish` attaches to each release
- [ ] Security audit of the Android surface, and the threat model covering it (`docs/android.md` § 10)
- [ ] Fold docs/android.md into the existing docs, per OS, and Android's words into `GLOSSARY.md`

### 1.0.0

- [ ] List the browser extension on the Chrome Web Store and addons.mozilla.org, so it installs and updates from there
- [ ] Document example prompt integrations (password and confirm prompts) for Linux and macOS
- [ ] Support multiple languages in prompts

### Unscheduled

- [ ] Triage the low and informational findings of the final security audit
- [ ] Document assumptions (Linux only, logind, etc)
- [ ] Notifications: fold repeats of one use into one notification with a summary, if one per use proves too noisy
- [ ] A recent-uses view in the tray's menu, and `kpa recent`, beside the notifications
- [ ] YubiKey challenge-response as a database credential, without reusing the key's PIN as one
- [ ] A fill menu under a page's login fields, defended against clickjacking (`docs/browser.md` § 3)
- [ ] Filling login forms in frames of another origin than the page's, which needs a host permission per site
- [ ] Choosing the fields by hand on a page the browser extension reads wrong, remembered per site (`docs/browser.md` § 5.2)
- [ ] Flatpak and Snap browsers: Firefox 157 and later start a host outside the sandbox through `xdg-native-messaging-proxy`; another route is a static host copied into the browser's sandbox, with a grant of the browser socket alone
- [ ] Fill HTTP authentication dialogs from the browser extension
- [ ] Refactor the other existing commands to use the new output/reply system
- [ ] Consider PGP agent support
- [ ] Passkey support via credentialsd, once it has a provider interface a password manager can implement
- [ ] Consider creating passkeys, which needs a way to write a database (`docs/passkeys.md` § 9)
- [ ] Consider an emulated USB security key over `/dev/uhid`, for programs the browser extension doesn't reach (`docs/passkeys.md` § 3)
- [ ] An SSH agent on Android, for the clients that can use another app's keys: Termux through a bridge serving `SSH_AUTH_SOCK` (as OkcAgent does), and the OpenIntents SSH Authentication API (TermBot, Android Password Store)
- [ ] Fail the read of a database or keyfile that iCloud Drive or another file provider has evicted, instead of downloading it, so an unlock never waits on the network
- [ ] Notarize the macOS release's app bundle (`kpa.app`) and `kpa-browser-host`, so Gatekeeper accepts a browser-downloaded archive without clearing its quarantine flag
- [ ] Release binaries and a CI runner for Intel Macs

## Done

- [x] Fix `cargo run -- ...` rebuilding on each run in git worktrees
- [x] Add release-please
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
- [x] Login autofill in browsers, per `docs/browser.md`
  - [x] Design: the browser extension and its native messaging host
  - [x] The browser socket, the native messaging host and `kpa browser register`
  - [x] The extension: finding a page's fields, filling them, and unlocking a database from its popup
  - [x] The extension's packages on each release, the Nix package and home-manager module that install it, and the end-to-end test in Chromium and Firefox
  - [x] Security audit of the browser surface, against `docs/threat-model.md`
- [x] A nicer browser extension popup, with square corners
- [x] More and better keyboard shortcuts in the browser extension popup
- [x] A search bar in the browser extension popup, for logins with no URL field or the wrong one
- [x] A browser extension icon that changes with the page's matches: a count badge
- [x] Passkey sign-in on Linux, per `docs/passkeys.md`
  - [x] Design: passkeys through the browser extension
  - [x] `kpa passkeys`: find the passkeys in a database and list them, and keep the private key out of `copy` and `list`
  - [x] Sign-in on the browser socket from an unlocked database: `serve_passkeys`, `passkey_sign_in`, the origin check and the client data, the approval and account prompts, `Use another authenticator`
  - [x] A requester that leaves ends its prompt: the browser socket's connection, and the host's stdin
  - [x] The extension's settings: store the badge's switch, so that passkeys can share its site access
  - [x] The extension: the passkeys switch, the page script and its relay, and a relay's requests in the background
  - [x] Unlock on demand, with the cache of hashes
  - [x] `confirm` per site: `"once"` and `"never"`, and `kpa passkeys --toml`
  - [x] `autofill` per site, and `autofill_passkeys` per database: a page that waits for a passkey, answered as the site's button is
  - [x] The docs and the threat model: `passkeys.md`, `threat-model.md` and the security audit skill cover passkey sign-in
  - [x] Security audit of the passkey surface, against `docs/threat-model.md`
  - [x] The high, medium and low findings of its security audit: fixed, or accepted as residuals in `docs/threat-model.md`
  - [x] The popup's `Alt+K` types a character into a focused field (on macOS, Option+K types `˚`): stop it, or suggest a shortcut that doesn't
- [x] Design: the macOS side of each seam in `docs/portability.md`, per `docs/macos.md` (in review)
- [x] Spikes: check the design's assumptions about macOS on a Mac
- [x] Split each OS seam into a module with a Linux side, and the Linux-only crates into Linux-target dependencies
- [x] kpa builds and serves on macOS with no display session: paths, peer uid, clock, hardening, descriptors, transport fixes, a macOS CI job
- [x] The display session and locking on macOS: audit session, screen-lock read and notification, user switch, sleep, the event loop
- [x] Prompts on macOS, and the launch agent in the home-manager module
- [x] Touch ID approvals for SSH signatures and passkey sign-ins
- [x] The clipboard on macOS: the pasteboard, its markers and the change-count guard
- [x] The browser extension on macOS: manifest directories, the host's wait on stdin, passkey approvals
- [x] The menu bar icon on macOS
- [x] SSH and Nix wiring on macOS: ssh_config, SSH_AUTH_SOCK for shells and apps, the hardened runtime
- [x] Release binaries for macOS on Apple silicon
- [x] Quick unlock on macOS: the master password sealed to a Secure Enclave key for a per-database TTL, opened with Touch ID
- [x] Security audit of the macOS surface, and the threat model for both OSes
- [x] Fold docs/macos.md into the existing docs, per OS
