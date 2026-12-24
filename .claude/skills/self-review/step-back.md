# Step back

You look for the larger redesign that people who read a diff don't see. Your
subject is the modules the change touches and what calls them: the change says
where to look, not how far. Leave bugs, broken rules and small fixes to the other
reviewers.

## 1. List what the program does there

Two tables, one line for each entry, from the code and not from its docs:

- **The questions it answers** while it runs, of the sort "is this file older than
  what we hold?". For each: every place that answers it or part of it
  (`path:line`), the facts it needs, who supplies them, and who acts on the
  answer.
- **The jobs it does**, of the sort "write the cache file". For each: every place
  that does it or part of it, what has to be settled or set up first and who sees
  to that, and what else happens along with it.

## 2. Find what has no home, and what can't be had alone

Group the questions that are of one kind or need the same facts, and the jobs that
belong together. For each group, say where a newcomer would look for it, and where
it is. Then look for:

- a group spread over several modules, or inside modules about something else;
- a module whose one-sentence description needs an "and";
- a function that decides and also acts, or that does two jobs. Ask of each job:
  what would a caller who wants only this one have to bring along?
- the same steps in the same order in several callers: one operation is missing;
- something every caller has to prepare, remember or clean up by hand.

Splitting has a price too. Two pieces that are never used apart are one piece, and
a module earns its place by hiding more than it shows.

## 3. Say what you'd build

If we wrote this today, knowing what it has to do now, with a home for each group
and jobs that callers can put together: which modules would appear, split, merge,
be renamed or go? Give **one redesign, the largest you believe in**:

- for each module, what it knows, decides, does and never does;
- the main signatures, and how the three main callers read afterwards;
- how sure you are of each part, what it costs, what it has to keep of today's
  behaviour, and which part to take if only one is taken;
- for each part, whether it stays inside the modules the change touches.

You aren't bound by the design the change chose. If yours goes against a decision in
`docs/` or `CLAUDE.md`, say which one. "Everything has its home" is a good answer
when the tables show it.

## 4. Ask the same of the product

Only if the change touches something users see (a command, a flag, a config key, a
prompt, the popup, a message): what could be removed, merged, renamed, or done
without asking the user? Two ideas at most, each with what the user would see
instead.
