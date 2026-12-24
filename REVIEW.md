# Review rules

What to look for in a change to kpa, and what to leave alone. The
[`self-review`](.claude/skills/self-review/SKILL.md) skill gives each
reviewer one of the sections below; Claude Code's `/code-review` reads
the whole file. The rules in [`CLAUDE.md`](CLAUDE.md) and the docs it
points to hold here too: breaking one is a finding.

## What counts as a finding

- It names a `path:line`, and what it costs: the input or the sequence of
  events that goes wrong, or what the next person to change this code pays.
  With no cost to name, it isn't a finding.
- The change introduces it, exposes it or makes it worse. A problem that was
  already there gets one line, apart from the findings.
- It is checked against the code around the diff: the callers, the
  constructor, the test, the doc. Say **verified** if you ran something or
  followed the whole path, and **reasoned** otherwise.
- It suggests the smallest fix, which is often to delete something.

A finding is a **blocker** if the change does the wrong thing, makes a
sentence of `docs/threat-model.md` false, breaks a rule of `CLAUDE.md` or its
docs, or puts an interface or a module where moving it later touches its
callers. Anything else with a cost is a **suggestion**.

"No findings" is a good review. Leave out:

- what `rustfmt`, `clippy -D warnings` or CI already fails on;
- a design the docs describe, the alternatives they turn down, and the
  non-goals of `docs/threat-model.md` § 8. If the design itself looks wrong,
  say so once, as a question;
- taste, and needs nobody has: another platform, a caller that doesn't exist,
  a setting nobody asked for;
- generated files: the lock files, `CHANGELOG.md`, the PNGs drawn from
  `assets/icon/`.

## Behaviour

- **The change does what was asked: all of it, and nothing else.** Quote the
  part of the request that is missing, or that nobody asked for. A refactor
  and a feature in one change are two pull requests. A small cleanup of a
  module the change touches may come along, in a commit of its own.
- **Every way out is right, not only success**: an error, a timeout, a
  cancel, a requester that leaves, a lock or a fresh unlock while a prompt is
  up, a file that changes between two reads. Whatever was set is put back
  once, by the last one that needs it.
- **Two things that overlap don't mix**: two requests, two prompts, two
  terminals, two databases. Check what they are told apart by, and whether
  two names for one thing compare equal.
- **It holds on both OSes**, and on a machine that isn't the author's: no
  program, directory or desktop taken for granted.
- **The same bug isn't left next door**: the other front ends, the other
  OS's file, the other browser, the other callers of what was fixed.
- **Tests fail without the change, and for the right reason.** A test that is
  loosened, skipped or rewritten needs a reason, since it may have been
  right. A test waits for the event, never for a time.
- **What the change says of itself is true.** Read each new "never",
  "always", "only" and "cannot" in its comments and docs as a claim, and
  look for the case that breaks it.

## Security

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

### Structure

- **Each thing is where someone would look for it.** Say what the module is
  for in one sentence: does it cover the new code? If nothing in the code is
  about the module it sits in, it belongs in another, or in a leaf of its own.
- **Dependencies follow the table.** Check every new `use crate::` that
  crosses subsystems. An arrow that isn't in the table is a finding, unless
  the change adds it there and it closes no cycle.
- **OS code stays behind its seam.** `#[cfg(target_os)]` appears at the module
  boundary only, OS code sits in that OS's file, and nothing outside names the
  mechanism.
- **Each part does its own job.** What asks a question doesn't act on the
  answer. What identifies a requester doesn't judge it. Defaults are the
  config parser's. What is specific to one front end stays out of what they
  share, its words included.
- **The interface is small, and hard to misuse.** Count what a caller has to
  know: the arguments, their order, what to call first, what each outcome
  means. Prefer one entry point to three, the type that holds the facts to
  its parts passed one by one, an enum to a `bool` or a nested `Option`, a
  type to values that always travel together, and a value that can't be built
  wrong to a check callers must remember. Code that relies on how another
  type works inside is a finding.
- **Names say what the thing is.** For each new name another file sees, say
  what you expect from the name and the signature alone, then read the body.
  Report each one that surprised you, that a reader would confuse with a
  neighbour's, or that gives one concept a second name.

### Simplicity

- **Everything the change adds is needed.** For each new type, field,
  parameter, function, trait, wrapper and setting, ask what breaks without
  it. If deleting it makes the complexity go away, delete it. If the
  complexity comes back in every caller, it earns its place. A trait with one
  implementation and no test double doesn't.
- **It isn't there already.** Search the repo for a type, function, queue or
  check that does this job, and cite it. Look for two types with the same
  fields, two functions that take the same step, and two ways to do one thing
  where one would do.
- **Nothing is repeated.** The same block at two places in the diff wants one
  function, if the two mean the same thing and would change together.
- **It reads the first time.** Report each place you had to read twice, or
  whose purpose you couldn't tell from the code. The fix is a simpler shape or
  a better name.
- **Each comment has earned its place.** Stop at every comment the change adds
  or touches, and ask what name, type or shape would make it needless. One that
  says what a name means, how to call something or what to do first usually
  points at the API: report it with the shape you'd have instead. It stays when
  code can't say it: a quirk of an OS or a protocol, a security reason, why an
  `unsafe` is sound, a unit or a limit.
- **No detours.** A needless clone, a scan where a lookup exists, a check made
  twice, a hand-written version of what std or a dependency already does, a
  `_` arm that hides a new variant.
- **Text is about the present.** Comments, docs and the CLI's messages say
  what is, in as few words as it takes: no history of the change, no "for
  now". `docs/` and `TODO.md` follow the rules in `CLAUDE.md`.
- **Only what belongs is committed**: no build output, no scratch file, no
  edit to a module the change has nothing to do with.
