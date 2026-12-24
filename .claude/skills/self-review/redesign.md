# Redesign one spot

Several people who read the code on their own complained about the same spot.
Their complaints are in your prompt.

Don't fix them one by one. They are symptoms: work out what is missing or
misplaced, so that with it in place none of them could be written. Read the code
around them, and everything that calls it, as far as you need to.

Propose **three designs that really differ**: in which modules there are, in
which one holds the facts, which one decides and which one acts, or in what a
caller has to know. For each:

- the modules, with what each knows, decides, does and never does;
- the main signatures;
- how the main callers read with it, from start to end;
- which complaints are left, and which new ones it invites;
- what it costs to get there: the files, the tests, the docs it contradicts, and
  the behaviour a user would see change.

Start with what is missing, in a few lines. End with the design you'd build, why
the other two lose, and what the current code gets right that any design has to
keep. Leave out bugs and small fixes, unless one shows why a design loses.
