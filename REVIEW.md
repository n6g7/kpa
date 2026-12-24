# Reviewing a change to kpa

What a reviewer of kpa has to know that isn't true of every project. The
`self-review` skill hands out the sections "Behaviour", "Security" and
"Design", each on top of its own rules; Claude Code's `/code-review` reads the
whole file. The rules in [`CLAUDE.md`](CLAUDE.md) and the docs it points to
hold too: breaking one is a finding.

## About

kpa is a small background program that keeps the user's KeePass password
databases unlocked in memory. Other programs on the same computer ask it, over
a socket, for a password, an SSH signature or a passkey sign-in, and kpa asks
the user before it answers. A "front end" is one of those sockets, with the
code that serves it.

## Running things

These must pass: `cargo fmt -- --check`,
`cargo clippy --all-targets -- -D warnings` and `cargo test`, and
`node --test "extension/test/*.test.js"` if `extension/` changed.

Reviewers may run single tests (`cargo test <name>`). They don't run the kpa
binaries, `ssh`, `ssh-add`, `gpg`, `security` or `launchctl`, which reach the
user's own keys and prompts.

## What counts as a finding

- A sentence of `docs/threat-model.md` that the change makes false is a
  blocker.
- The non-goals of `docs/threat-model.md` § 8 aren't findings.
- The lock files, `CHANGELOG.md` and the PNGs drawn from `assets/icon/` are
  generated: leave them out.

## Behaviour

- **It holds on Linux and on macOS**, with a display session and without one.
- **Every way out is right**, also when a requester leaves, when a lock or a
  fresh unlock comes while a prompt is up, and when a database file changes
  between two reads.
- **Two things that overlap don't mix**: two prompts, two terminals, two
  databases, two requests for one key.
- **The same bug isn't left next door**: the other front ends, the other OS's
  file, the other browser.

## Security

This applies to a change to `src/` or `extension/` outside their tests, to a new
dependency, and to a change to `nix/hm-module.nix` or to how a release is built.

Read §§ 2 and 6 of `docs/threat-model.md`, and the threats of § 7 that name
what the change touches. This is a reading of the diff and not an audit:
don't run the `security-audit` or `robustness-audit` skill.

- **Every goal the change touches still holds**, clause by clause. Cite the
  clause (`G-5.3`). An asset that goes somewhere the table of § 6 doesn't
  list is a finding, and so is a sentence of the model that the change makes
  false and leaves in place.
- **Every copy of a secret is wiped**, the ones nobody wrote included: a
  buffer or a map that grows, a clone, a `format!`, a serializer's buffer, an
  error that quotes its input, the padding of a boxed value, what a
  dependency returns.
- **Text from outside is escaped where it is shown.** Entries, pages,
  requesters and hosts choose text that ends up in a prompt, a terminal, the
  log, the tray or a child's arguments. It must not end its line, its quotes
  or its field.
- **Limits come before the work.** A size, a count or a cost read from a file
  or a socket is checked before it is allocated, looped over or derived
  with. A deadline covers the whole exchange, not each read.
- **What can't be read is refused, or takes the stricter path**: a missing
  field, a claim that doesn't decode, a peer whose origin is unknown.
- **The check comes before any effect, on every route to it**, and lives with
  the other checks (`authz`, a front end's own `authz`). Who a peer is comes
  from the OS, never from what the peer says.
- **`unsafe` is needed**, and its comment says why it is sound.

## Design

Read `docs/module-structure.md` and `docs/portability.md`.

- **Dependencies follow the table.** Check every new `use crate::` that
  crosses subsystems. An arrow that isn't in the table is a finding, unless
  the change adds it there and it closes no cycle.
- **OS code stays behind its seam.** `#[cfg(target_os)]` appears at the module
  boundary only, OS code sits in that OS's file, and nothing outside names the
  mechanism.
- **What is specific to one front end stays out of what they share**, its
  words included.
