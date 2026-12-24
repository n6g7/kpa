# The cold reader

A programmer who joined today gets an API's names and signatures, with no
comments and no code, and writes what they think calls it. What they get wrong
is what the names and types don't say. It is a test of the API, never of the
reader.

## 1. Write the prompt to a file

Put it outside the worktree (`mktemp`), in this order. Write its path and the
base commit out in the commands below: a shell variable doesn't outlast the
command that set it.

**The prompt**, as it is:

```text
You are a programmer who joined a project today. All you know about it: kpa is
a small background program that keeps the user's KeePass password databases
unlocked in memory. Other programs on the same computer ask it, over a socket,
for a password, an SSH signature or a passkey sign-in, and kpa asks the user
before it answers. A "front end" is one of those sockets, with the code that
serves it.

Below is part of its API: names and signatures, with the comments and the code
taken out. Lines that start with `+` are new, and they are what this is about;
the rest is there for context. Use no tools and look nothing up: answer from
this text alone. Don't be polite about it, and don't talk yourself into
understanding: if a name could mean two things, you don't know what it means.

Answer in three parts, and nothing else.

1. What I think each new thing is. One line for each `+` type, function, method,
   field and variant that isn't obvious: what you take it to be, what you'd
   expect to get back, then `sure`, `guess` or `no idea`.
2. The code I would write for each task below, a few lines each. Mark each line
   you had to guess at with `// ?` and what you were unsure of.
3. What tripped me up, worst first, ten at most: names I couldn't tell apart,
   names that seem to say something else, things I'd have to read the body to
   use, things I see no use for.
```

**The tasks**: two to four things the callers of the new code have to get done.
Say them as a user or a caller would ("give up after 30 seconds"), without the
API's own words: a task that says "approve" gives away what `approve` does.

**The API**, which the script writes:

```sh
python3 -I .claude/skills/self-review/api.py <base sha> >> <prompt file>
```

For a sketch, write the signatures by hand instead. For something users see (a
command, a flag, a config key, a prompt), list the names or the texts as they
appear, without their help or docs, and ask what each does and what they would
type, set or answer for each task.

## 2. Start the reader

Give it a session of its own, on the model you run on. A subagent won't do: it is
handed the user's latest messages, which may be about this very API.

```sh
cd "$(mktemp -d)" && claude -p --safe-mode --strict-mcp-config \
  --no-session-persistence --tools "" --model <your model> < <prompt file>
```

If you can't run that, use the Agent tool with `subagent_type: "Explore"`, which at
least doesn't get `CLAUDE.md`. Tell it to read that one file, to do what it says and
to open nothing else, and say in the pull request that the reader was a subagent.

## 3. Count the misses

You know what the code does, so you do the marking. On the `+` lines, a miss is:

- a wrong guess about what something is, does or returns, however sure;
- a "no idea";
- a right guess marked unsure, if the other reading would compile and do
  something else;
- code for a task that wouldn't do the task.

A reader without a miss passes the API. What it says about the other lines is an
idea about code that was there already (step 3 of the skill), and never a miss.

Fix each miss in the API: a name, a type in place of a `bool` or a `String`, a
smaller surface, a method that moves. If what is missing is a fact no name can
hold (a quirk of the OS, a unit, a security reason), a doc comment is the right
fix: write it, and list it in the pull request. Don't explain anything to the
next reader.

Then start a new reader, with the same tasks and the new API: the last one has
learned too much. **Three readers in all**, the first included.

## 4. When the third one still misses

**What a subsystem exports, or a name users see: stop and ask the user.** Other
code or people's habits will depend on it. Give them two or three candidates,
the best you have found so far or the designs of a [redesign](redesign.md), and
for each: the signatures, a caller using them, what is good and bad about it, and
what the reader still got wrong. Say which one you'd take. Ask with
`AskUserQuestion` if you have it; an agent working for another one asks that one.

**What only the subsystem's own files use:** keep the best version, and list what
the reader still got wrong in the pull request.
