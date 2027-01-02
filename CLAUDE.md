# kpa — notes for agents

## Design for Linux and macOS

kpa runs on Linux and macOS, from one code base. Every interface you add
or change must be one both OSes can sit behind without its callers changing.
Read [`docs/portability.md`](docs/portability.md) before
working on any OS seam it lists: socket peer identity, request origin, file
locations, auto-lock and D-Bus, the clipboard, the tray, prompts,
process hardening and the service manager.

- Shape each API around what kpa needs, not the OS mechanism behind it,
  and keep Linux and macOS types inside the module that uses them.
- Apply this to the code your task touches. Don't rewrite other code just
  to make it portable.
- macOS code lives only behind the seams in `docs/portability.md`: a module
  with one API and a file per OS, chosen with `#[cfg(target_os = …)]` at the
  module boundary, never inside callers.
- macOS-only dependencies are macOS-target dependencies, and Linux-only ones
  Linux-target dependencies.
- No stub modules: an OS's file implements its seam, or the module isn't
  built on that OS. The exception is a setting only one OS has, whose file
  for the other says so (`SUPPORTED = false`), so that config refuses it.
- Windows stays out of scope.

### Android

Android is the 0.8.0 milestone, designed in `docs/android.md` on draft PR
#139 (kept as the reference). It adds a third target beside Linux and macOS;
the rules above hold for it where they apply.

- Android code goes in two places: a `kpa-android` crate, and the Android
  sides of the seams a `kpa-core` crate holds (`clock`, `log`), chosen with
  `#[cfg(target_os = "android")]` at the module boundary like the others.
- No Android code goes in the `kpa` crate.
- `kpa-core`, `kpa` and `kpa-android` are the workspace's crates, each a
  directory under `crates/` (`docs/module-structure.md`). `kpa-android` holds
  no code yet: the Android front ends are later tasks in `TODO.md`.
- Android's words (fill service, credential service, request screen,
  sign-in sheet, biometric dialog) are defined in `docs/android.md` § 1.
- The emulator tests run on the oldest Android kpa supports (`minSdk`) and on
  the one it targets (`targetSdk`), both API 37 today. A change that raises
  `targetSdk` above `minSdk` adds the other level to CI and to the dev shell.
- The developer's emulator is `emulator-5554`. An agent runs its emulator
  with its own `KPA_ANDROID_AVD_HOME` and `--port` 5580 or above, passes
  `--serial` to `install` and `test`, and stops only its own emulator
  (`adb -s <serial> emu kill`). It never runs `adb kill-server`,
  `gradle --stop` or a pattern kill: the developer and other agents share the
  adb server and the Gradle daemons.

## Keep subsystem dependencies a DAG

A subsystem is a top-level module (declared in a crate's `lib.rs`) with
everything below it; each module under `crates/kpa/src/frontends/` is one too.
Between crates, Cargo enforces the direction: `kpa-core` uses neither app.
Subsystems depend on each other in one direction only, even though Rust
compiles cycles. Read
[`docs/module-structure.md`](docs/module-structure.md) before adding a
subsystem or a dependency between two.

- No cycles between subsystems. Inside one, files and their `mod.rs` use
  each other freely.
- Front ends (`crates/kpa/src/frontends/*`) don't use each other: what two of them
  share lives in a subsystem below them (`crates/kpa/src/ssh/`).
- Only front ends drive `databases` (unlock, lock). `ssh/` may read it
  through a guard it is handed, `passkeys/` through the open database it
  is handed, and `otp.rs` an entry it is handed; `daemon/` builds
  and wires it.
- A `DeriveOnly` value is read only through `Opaque::reveal`, under an
  `#[allow(clippy::disallowed_methods)]` that says what it derives; anything
  else is handed `Shareable` values only.
- No `impl` blocks for another subsystem's types, and no blanket impl whose
  only real implementor is one of them.
- Export a small API. `pub(crate)` added to reach into another
  subsystem's type is a smell.
- Keep decisions pure (data in, decision out). Add a trait only for a
  callback that can't be avoided or a test fake, defined by the subsystem
  that calls it.
- One responsibility per file, and a directory once it has parts.
- Apply this to the code your task touches, as above.

## `docs/` holds reference docs

Each doc in `docs/` is permanent: it describes how kpa works and why, in
the present tense, never as a list of changes to make to kpa or to another
doc.

- No recommendations, proposals, options left to choose between, or open
  questions. The milestones kpa works toward go in `ROADMAP.md`; work
  still to do, and ideas kpa might take up, go in `TODO.md`.
- An alternative kpa turned down may stay, as the reason for what it does.
- Where a doc describes a design that isn't built yet, it says so plainly
  at that spot.

## Use the glossary's words

Names in code, docs, commits and the messages users see follow
[`GLOSSARY.md`](GLOSSARY.md): one word for each of kpa's concepts, and none of
the words under its `_Avoid_`.

## Review your change before the user does

Every module's API says what it is for and how to use it through its names
and types; a comment is for what those can't say. The `self-review` skill has
fresh subagents check that and the rest of a change, with what
[`REVIEW.md`](REVIEW.md) says about kpa. Use it:

- **before you write a new module or public type**, for its API;
- **when a change is finished and its tests pass**, before you open its pull
  request, and again before you push a substantial rework of an open one. A
  change to docs alone, a dependency bump and a one-line fix don't need it.

It needs no go-ahead. An audit (`security-audit`, `robustness-audit`)
does. An agent that writes a change in its own worktree reviews that change
itself, before it reports back.

The skill is the user's own and isn't in this repo. Where it isn't installed,
read your diff against `REVIEW.md` yourself, and say so in the pull request.
