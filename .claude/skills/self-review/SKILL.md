---
name: self-review
description: Design and review your own change to kpa before the user sees it. Before you write a new module or public type, sketch two APIs and try one on a reader who sees only its signatures. Once the change is finished and its tests pass, fresh subagents review its design, then its behaviour and security; you fix what they find, and the pull request says what you left. Use before adding a module or a public type, before opening a pull request, and before pushing a substantial rework of an open one. Also use when asked to self-review, or to review a branch of this repo. It reads a diff; security-audit and robustness-audit are the audits.
---

# Self-review

Whoever wrote a change reads it with their own reasons in mind, and finds it
clear. Reviewers who have only the request and the code see what the user will
see.

What matters most is design: every module's API says what it is for and how to
use it through its names and types, and the code is as simple as what it has to
do allows.

- [`REVIEW.md`](../../../REVIEW.md): the rules reviewers check a diff against.
- [`cold-reader.md`](cold-reader.md): how to test an API on someone who only sees
  its signatures.
- [`step-back.md`](step-back.md): for the reviewer who lists what the program
  decides and does, and looks for what has no home.
- [`redesign.md`](redesign.md): for the one who redesigns a spot that several
  reviewers complained about.

## Before you write a new module or public type

Get **two APIs that really differ**: in who holds the state, in how many entry
points there are, or in what the caller has to know. Each has its signatures and
what a caller does with them.

- **One is yours**, for the code as it is.
- **The other comes from someone who hasn't seen the code.** Write them a brief:
  what the program is, who asks it for what, what it can rely on, and numbered
  rules for what must hold, with what can change halfway and how each request can
  end. Leave out every name in the code, and don't hint at how the work is divided:
  "everything about who is asking" already draws a module. Have them design it in a
  session of their own, as for a [cold reader](cold-reader.md), and ask for the
  modules, their signatures, how one request reads from start to end, and the
  alternative they turned down.

Take the one whose callers have to know least, or the best of both, and try it on a
[cold reader](cold-reader.md) before you write any of its code. The pull request
says in one line what you turned down, and why.

## 1. Pin the diff

Start once `cargo fmt`, `clippy` and the tests pass. What you have committed and
what you haven't are reviewed together.

```sh
git merge-base HEAD origin/main             # the base; on a stack: the branch below, not main
git diff --stat <base sha>
git ls-files --others --exclude-standard    # new files, which the diff leaves out
python3 -I .claude/skills/self-review/api.py <base sha>    # the API that changed
```

Read it through yourself first. Take out what you wouldn't defend: debug
output, leftovers, edits the task didn't need.

Your own reading is the whole review of a change to docs alone, a version bump
of a dependency, or a one-line fix.

## 2. Review the design

Start these together, in one message:

| Reviewer | When | Gets |
|---|---|---|
| Rules | always | the prompt below, with the section "Design" of `REVIEW.md` |
| Cold reader | an interface changed | [`cold-reader.md`](cold-reader.md) |
| Step back | an interface changed | the prompt below, with `step-back.md` |

An interface changed if `api.py` prints a line that starts with `+`, or if a
command, a flag, a config key or a prompt is new or renamed.

Rules and Step back are `general-purpose` subagents. Don't use forks: a fork has
your reasons. Don't give one reviewer two jobs: it skims both.

```text
Review a change to kpa, a KeePass agent in Rust. You are seeing it for the
first time, and you judge what is there.

Worktree: <absolute path>
The change: `git diff <base sha>`, and the new files that
`git ls-files --others --exclude-standard` lists.
What was asked for: <the user's request in their own words, and what they
decided since. Not what you did, or why.>

<For Step back and for a redesign:>
Read .claude/skills/self-review/<step-back.md or redesign.md> and do what it says,
with CLAUDE.md and docs/module-structure.md for how kpa is laid out.
<For a redesign, the complaints, in the reviewers' own words.>

<For a section of REVIEW.md:>
Read "What counts as a finding" and "<section>" in REVIEW.md, the docs that
section names, and CLAUDE.md. Review the change against "<section>" alone.
Read the whole of what it touches: the code around each hunk, the callers, the
types it uses. Go through all of the diff, and don't stop at the first finding.
Answer with the findings, worst first, and nothing else:

[blocker|suggestion] path:line: what is wrong
  Cost: the input or sequence that fails, or what it costs the next change
  Fix: the smallest one
  Verified|Reasoned: how you know

Then "Already there:", one line for each older problem you came across, and
"Not checked:", what you couldn't see or run, and which of those docs you
didn't open. If you found nothing, say "No findings".

<For all of them:>
Change nothing: no edits, no commits, no posts to GitHub, no subagents. You may
run single tests (`cargo test <name>`). Don't run the kpa binaries, `ssh`,
`ssh-add`, `gpg`, `security` or `launchctl`: this is the user's own computer.
```

## 3. Improve the design

Check every finding and idea in the code before you act on it.

**When three or more complaints are about one spot, stop fixing them.** Three names
for one question, or an argument nobody can place, are signs that something is
missing. Start one more subagent, with the prompt above and `redesign.md`, and give
it the complaints as the reviewers wrote them. Build the design it picks if you
agree and it stays within what the change adds. Otherwise its three designs, with
what is good and bad about each, are what you show the user.

Then, for each finding and idea:

- **About code the change adds or rewrites:** do it now, while nothing depends on
  it, even if it is large.
- **About code that was there already:** a rename, a deletion or a merge that
  stays inside the modules the change touches goes in too, in a commit of its
  own. List anything larger for the user: three ideas at most, best first.
- **About the product:** list it for the user. Never do it unasked.

You need a line of code, a doc or a test to turn something down. "I meant it
that way" doesn't count: if a reviewer misread the code, the user can too. What
the user decided stands, and an idea against it goes on their list.

After a redesign, the new API gets a new cold reader, who counts as its first.

## 4. Look for bugs

Now that the code has the shape it will ship with, start one reviewer for each
section that applies, with the same prompt:

| Section | Applies to |
|---|---|
| Behaviour | any change to code, the build, CI or the Nix files |
| Security | a change to `src/` or `extension/` outside their tests, a new dependency, or a change to `nix/hm-module.nix` or to how a release is built |

- **Real:** write the test that fails, then fix it.
- **Wrong:** show why, as above.
- **There before the change:** don't fix it here. Tell the user.

Run `cargo fmt`, `clippy` and the tests again. If a fix changed an interface or
touched what the security reviewer read, send the new diff to the reviewers
concerned (`SendMessage`, so that they keep what they know), and ask whether
their findings are settled and whether the fixes broke anything. Do this once.
Whatever is still open after it goes to the user.

If you can't start subagents, do each review yourself, one at a time, reading
the change from the top for each. The pull request says so.

## 5. Say what happened

Put this at the end of the pull request's description, above any attribution
line, and leave out the lines that have nothing to say:

```markdown
## Self-review

Design, behaviour, security: 9 findings, 7 fixed. Cold reader: passed on the second try. One redesign: `prompt::asker`.

- **Turned down:** one `Asker` for all three kinds of prompt. Callers had to know which methods each kind has.
- **Not changed:** `src/prompt/program.rs:94`: `Program` keeps its trait, which `Scripted` implements in tests.
- **Still unclear:** `Declined::Interrupted` (internal): the reader took it for a cancel.
- **Not checked:** the Touch ID sheet, which needs a person at a Mac.

Ideas for you:

1. **Merge `Surface` and `PromptOn`** (`src/prompt/`, 6 files): both say where a prompt appears.
2. **Product: drop `kpa status --long`**: it prints what `kpa list` does.
```

List every finding you didn't act on, with the reason: it is what the user has
to decide. Leave out what you fixed. A change that needed no reviewer says
"Self-review: read by its author only."

## Keeping the rules useful

When the user's review of a pull request points out something that would be
wrong in other changes too, offer them the rule you would add to `REVIEW.md`, or
the one you would sharpen. Add it in a pull request of its own once they agree.
What a machine can check becomes a clippy setting or a test instead.
