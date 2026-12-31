---
name: security-audit
description: Full security audit of kpa against docs/threat-model.md, on Linux and macOS in one run — fans out parallel subagents, one per group of threat-model goals (sockets and uid isolation, secret flow and persistence, file input and database integrity, lock lifecycle and prompt routing, clipboard and entry content, claims and model gaps, SSH agent policy, the browser surface, passkey sign-in), each covering both OSes, verifies each finding independently, and writes one report in a fixed structure that humans can read and remediation agents can act on finding by finding. Use when asked for a security audit, a security review, a pentest-style pass, or to check the code against the threat model. Supersedes secret-hygiene-audit; robustness-audit remains the deep method for file-input crashes and hangs.
---

# Security audit

Test every claim in `docs/threat-model.md` against the code, and report in a
structure that a person can skim and a remediation agent can pick up one
finding at a time.

The threat model is the spec. A finding is only as good as its mapping to
it: which goal (`G-n`) breaks, for which actor (`ACT-n`), across which
boundary (`TB-n`), and which bucket of §9 it falls in. Read the whole of
`docs/threat-model.md` before anything else, and have every subagent read
it too.

Two parts of §6 shape the work. The table at its head says where each
asset may go: an asset anywhere else is a finding. And the goals that make
several claims list them as numbered clauses: test them, report on them
and cite them one clause at a time, as `G-5.3`. A goal without a list is
one clause.

kpa runs on Linux and on macOS, and every claim holds on both unless it
says it is one OS's. One audit tests both, in one run, and writes one
report: each goal clause has a status per OS, and each finding says which
OS it holds on.

## Hosts

The audit runs on two machines at once.

- **The Mac** is the machine the audit runs from, and it is the user's
  own: their databases, their running kpa, their clipboard and screen, their
  SSH agent. It runs the macOS side, under the strictest rules below.
- **The Linux box** is an EC2 instance that
  [`linux-host/`](linux-host/README.md) provisions, and it is the
  audit's alone: nothing of the user's is on it. It runs the Linux side
  and the code both OSes share. It has root (`sudo`), a desktop of its own
  (`audit` logged in at boot to a headless sway on seat0, under a real
  logind session; `WAYLAND_DISPLAY=wayland-1` in its user service
  manager), a second uid (`other`), subordinate ids for user namespaces,
  `strace`, `ltrace`, `gdb`, `bpftrace`, Chromium and Firefox. It has no
  KVM, so the flake's `browser-e2e` check (a NixOS VM) doesn't run there;
  `extension-find` and `hm-module-browsers` do. It is x86_64 unless the
  workspace was applied for arm64, and the Mac is arm64: allocators,
  stacks and timings differ between the two as well as the OS.

`<linux-host>` below is the `linux-host` directory where `tofu apply` ran:
the one holding `terraform.tfstate` and `.agent/`, in the main checkout or
a worktree. The box is reached with
`ssh -F <linux-host>/.agent/ssh_config kpa-audit <command>`, and with nothing
else: no other `ssh`, key or SSH agent, and no `~/.aws`. Files go over the
same connection (`tar -c … | ssh -F … kpa-audit 'tar -x -C …'`). Its AWS
calls (start, stop, console output) take the agent's own credentials:
`AWS_CONFIG_FILE=<linux-host>/.agent/aws_config AWS_SHARED_CREDENTIALS_FILE=/dev/null aws …`.

The Mac's shell is zsh, which doesn't split a `$VAR` into words: a command
kept in a variable (`$SSH 'cmd'`) fails, so define a function. The config
shares one connection between calls, and the box's sshd allows 10
sessions on a connection, so each agent (`<id>`: `orch`, `w<n>`, or a
finding's id) keeps one of its own:

```sh
box() { ssh -F <linux-host>/.agent/ssh_config \
  -o ControlPath=/tmp/kpa-audit-<id>-%C kpa-audit "$@"; }
```

Close it before you reply, with
`ssh -F <linux-host>/.agent/ssh_config -o ControlPath=/tmp/kpa-audit-<id>-%C -O exit kpa-audit`.
A command dies with its connection, and a tool call ends after a few
minutes: start anything longer on the box detached
(`setsid nohup … > log 2>&1 < /dev/null & echo $! > pid`), and poll its
log.

Each host's tools trip a script written for the other:

- **The Mac** has BSD tools, and the user's Nix profile may put GNU's or
  another build's first on `PATH`: name `/usr/bin/stat` and `/bin/ps`, and
  edit files with the Edit tool or a short Python script, not `sed -i`. No
  `setsid` (`nohup … &`, then stop it by PID) and no `%N` in `date`. `ps
  aux`, `ps -M` and `ps -o rss,time` are refused in the agent's sandbox;
  `pgrep -lf` and `ps -p <pid>` work. A build needs the shell's Nix
  variables (`SDKROOT` among them); run a test binary under `env -i`. A system
  binary (`/bin/sh`, `/usr/bin/perl`, `/usr/bin/timeout`: everything under
  System Integrity Protection) drops `DYLD_*` from its environment: name
  `DYLD_INSERT_LIBRARIES` on the `env -i` that starts the plain-built
  binary itself, with no shell, `timeout` or other wrapper between them. A
  glob that matches nothing is an error in zsh.
- **The box** runs NixOS: no `/bin/bash` and no `/usr/bin/<tool>`. Start a
  script with `#!/usr/bin/env bash`, and give one that runs under `env -i`
  `PATH=/run/current-system/sw/bin`. `cargo` is in the dev shell only
  (`nix develop ~/scratch/audit/tree -c …`, and `…/tree#fuzz` for the
  fuzzers, whose first build takes about 10 minutes). kpa is
  non-dumpable, so a plain `strace` of it prints pointers, not paths:
  `sudo -n strace -u audit -f -y …` prints them (under `env -i`, name
  `/run/current-system/sw/bin/strace`). It has no `/bin/echo`: a prompt
  stand-in is `/bin/sh -c`, and its Python has no `dbus`. End `sway` with
  `swaymsg exit`: nixpkgs' wrapper's PID isn't the compositor's.
- **On both,** the agent's own safety check refuses a removal whose target
  may be empty (`rm -rf "$D"/x` with `D` unset): write the path out, or
  use `${D:?}`.

Where each check runs:

- **The code both OSes share** (most of kpa: the databases, the three
  protocols, the agent's policy, passkeys, matching, what a prompt says):
  once, on the box, where `strace` and `/proc` watch it best.
- **A seam** (each row of `docs/portability.md`'s table): on each OS, with
  that OS's methods. A workstream's section lists its macOS checks under
  **On macOS**; the rest of the section runs on the box.
- **A check that costs little on both** (a protocol's abuse cases, a
  prompt's text, a lock race): on both. The seams are meant to keep one
  behaviour, so a difference between the two results is a lead.

`<scratch>` and `<run>` name a directory on each host. On the Mac
`<scratch>` is the scratchpad or per-job temporary directory your
environment announces; on the box it is `~/scratch`. `<run>` is a short
private directory under `/tmp` on each (phase 0).

An audit with no box has no Linux side, and one run from a machine that
isn't a Mac has no macOS side: the clauses that rest on that OS's seams
are `not checked` there, and the report says so. The Linux side runs only
on the box: its rules are for a machine with nothing of the user's on it.

## Rules

- **Prove it, don't read it.** Every finding is labelled **verified** (you
  ran it and watched it happen) or **reasoned** (you read the code). Never
  let the second pass as the first. A clean check is a result too: record
  what was observed, and on which OS, not what was meant to be observed.
- **Never modify the repo to test it.** All builds, harnesses, fixtures,
  sockets and daemons live in `<scratch>`. On the Mac,
  `git status --porcelain` must be unchanged at the end (the report is
  git-ignored). `cargo fuzz` and the live clipboard tests write into the
  tree they run in, so run them from a copy of it
  (`git archive HEAD | tar -x -C <scratch>/audit/tree`). The box gets the
  audited tree the same way, never a clone. A copy that carries a test or a
  hook of yours builds with a profile of its own, one per copy (add
  `[profile.w4] inherits = "release"` to its `Cargo.toml`, build with
  `--profile w4`, into `target/w4/`), or into its own `CARGO_TARGET_DIR`:
  two copies built under one profile into one directory share a package
  hash and a file name, so the second build replaces the first's `kpa` and
  Cargo runs one copy's test binary for the other.
- **Never touch the user's real setup: the Mac.** Everything on it is the
  user's, and a test that reaches it has a visible or lasting effect.
  - Always pass `--socket` and `--config` pointing into the scratchpad,
    and set `ssh_agent.socket` in that config. On a Mac the socket
    directory (`~/Library/Application Support/kpa/`), both caches
    (`~/Library/Caches/kpa/`) and the browser socket the host connects to
    come from `$HOME` alone: start every kpa process (daemon, CLI, host,
    `kpa browser register`) under `env -i` with `HOME` set to a directory
    under `<run>` (a socket's path holds 103 bytes on a Mac),
    `XDG_CONFIG_HOME` into the scratchpad, a `PATH`, and nothing else it
    doesn't need. Never connect to the user's sockets, read their config or
    open a real database. A test binary of kpa's runs the `kpa` CLI with its
    own environment (`run_cli` in `tests/common/mod.rs`): run the whole
    test binary under `env -i` with a scratch `HOME`. `pgrep -lf kpa`, not
    `pgrep -a`, which on a Mac lists ancestors.
  - Set `password_prompt`, `ssh_agent.confirm_prompt` and
    `passkeys.confirm_prompt` to scripts of your own, and
    leave `device_check` unset, in every config. With `password_prompt` unset
    a Mac asks through an `osascript` dialog on the user's screen, and with
    `device_check = true` an approval is a Touch ID sheet. A real sheet or
    dialog goes up only if the user agreed to it in phase 0, in their own
    words to the orchestrator (permission another agent passes on doesn't
    count), and only the orchestrator raises one: a subagent can't talk to
    the user. A workstream prepares it as an interactive check (see
    Interactive checks on the Mac).
  - A spawned `kpa serve` runs in the user's login session, which has
    graphic access: it puts its padlock in the menu bar, runs AppKit's
    event loop and watches the user's real screen lock (reading it only).
    Prefer the in-process daemon `tests/common/mod.rs` builds, which runs
    no tray: spawn `kpa serve` only for what is about the process itself
    (hardening, the main thread, the tray, start-up).
  - The pasteboard is the user's clipboard. A `copy` writes it, and expiry
    and a lock clear it. A daemon with the real backends also clears it as
    soon as its main thread runs AppKit's queue, if it holds a copy of
    kpa's, one the user's own kpa made included: a spawned `kpa serve`
    does, and so does a harness that drains the main queue. Run anything
    that copies, or drains the main queue under `Backends::real`, only if
    the user agreed to it in phase 0, with fixture values only, the
    scenario on another thread and `dispatch_main()` on the main one
    (`extern "C" { fn dispatch_main() -> !; }`), since a copy runs on
    AppKit's main queue. Without the agreement, copy only in kpa's own unit
    tests, which use private named pasteboards.
  - Workstreams share the pasteboard, the menu bar and the screen's lock
    state. Run every command that writes, reads or clears the general
    pasteboard, drains the main queue under `Backends::real`, or spawns
    `kpa serve` under `lockf -t 300 <scratch>/audit/mac-desktop.lock …`,
    for one check at a time: `lockf -k` alone waits forever behind a long
    hold. Never save the user's pasteboard to put it back: that reads
    what they copied. What a check's copy replaces is lost, as the user
    agreed. Read the content only to compare it with a fixture value,
    inside the command (`[ "$(pbpaste)" = <fixture> ]`), never into a file
    or the output. Its types say what kpa wrote, and reading them needs no
    harness:
    `osascript -l JavaScript -e 'ObjC.import("AppKit"); JSON.stringify(ObjC.deepUnwrap($.NSPasteboard.generalPasteboard.types))'`.
  - **Quick unlock** (`quick_unlock_ttl`) turns a second unlock within the
    TTL into a real Touch ID sheet: set it where the real Secure Enclave
    backs it only in an interactive check. W4's tests use a fake enclave.
  - **Notifications.** Only a process in an app bundle posts, and kpa's
    bundle identifier is the user's own kpa's: a post asks for a permission
    on their screen, and a withdrawal removes what their kpa posted. Never
    start kpa from a `.app` bundle: a plain binary posts nothing and logs
    one warning. Post nothing to the user's screen unless the user agreed in
    phase 0.
  - Never post a distributed notification named `com.apple.*`
    (`screenIsLocked`, `screenIsUnlocked`): it reaches the user's own kpa
    and every app of the session. Never lock the screen, switch users,
    sleep the Mac or change its power settings, unless the user agreed in
    phase 0 to have their screen locked: then the orchestrator locks it
    with `pmset displaysleepnow` (it locks when the Mac asks for the
    password at once), as an interactive check, and waits for them to
    unlock it. Their own kpa locks too.
  - Never run `ssh`, `ssh-add`, `ssh-agent`, `ssh-keygen` against an agent,
    `gpg`, `security`, `launchctl`, `defaults write`, `tccutil`, `pmset`
    (but as above) or a debugger attach (`lldb -p` asks for the user's
    password to allow developer tools). The user's git remote and commit
    signing go through their SSH agent and pinentry, and these commands
    change what those do. Drive the agent socket with raw frames from a
    harness: the real OpenSSH tools run on the box. `ssh-keygen` may make
    and read key files. Read GitHub with `gh`, never `git fetch`.
  - Never start the user's browser or open one of its profiles: browsers
    run on the box.
  - `kpa pick` runs the `fzf` on `PATH` under the user's own `fzf` options,
    which can name a history file and bind keys to programs, and ends in a
    `copy`. Run it with `FZF_DEFAULT_OPTS` and `FZF_DEFAULT_OPTS_FILE` set
    by you, on a terminal of your own (a pty), against an in-process
    daemon; put a script of yours first on `PATH` where the test isn't
    about the real `fzf`; and copy only as above.
  - A Mac has no `strace`, and `dtruss` (System Integrity Protection) and
    `fs_usage` (root) are out of reach. Watch file effects by snapshot
    (`stat -f`), and calls by interposing them (`DYLD_INSERT_LIBRARIES`)
    on a plain `cargo build`, which has no hardened runtime. Another uid
    takes root: a check across the uid boundary runs on the box.
- **Keep workstreams apart: the box.** The box is the audit's, so there is
  no user's setup to protect on it, and `sudo` is there for what a check
  needs. But nine workstreams share it, and what one changes another sees.
  - Always pass `--socket` and `--config` pointing into your work
    directory, and set `ssh_agent.socket` in that config. The browser
    socket's path is not a setting: `kpa serve` binds it under
    `$XDG_RUNTIME_DIR` whatever `--socket` says, so start every daemon,
    host and client with `XDG_RUNTIME_DIR` set to `<run>` (a socket's path
    holds 107 bytes on Linux, and a work directory's path can be longer:
    every socket lives under `<run>`). Its `copy` then finds no compositor
    but one that listens in that directory. Start `kpa serve` with
    `XDG_CACHE_HOME` and `HOME` set into your work directory, where it
    writes its key cache and passkey cache, and list `known_hosts` files of
    your own in `ssh_agent.known_hosts`.
  - A spawned `kpa serve` talks to logind on the system bus and to the
    session bus: it shows a tray icon and holds a sleep inhibitor while
    something is unlocked. Start two private `dbus-daemon`s and pass both
    `DBUS_SESSION_BUS_ADDRESS` and `DBUS_SYSTEM_BUS_ADDRESS`, under
    `env -i` with only what it needs: without them it subscribes to the
    box's real logind, and another workstream's `loginctl lock-session`
    locks it mid-test. Where the test isn't about
    `kpa serve` itself, build the daemon in-process instead, as
    `tests/common/mod.rs` does: the harness hands it its file locations,
    the display session and each requester's origin, and a private bus if
    it wants lock triggers. `Backends::real` still reads the session bus
    and `WAYLAND_DISPLAY` from the environment: start such a harness under
    `env -i` with only what it needs. A `Backends` of your own can't be
    built outside the crate (`CancelToken` and `prompt` are private), and
    kpa's own test doubles are `cfg(test)`, out of a harness crate's reach.
    The rig that works is `Backends::real` with `password_prompt` and
    `ssh_agent.confirm_prompt` set to `sh -c` scripts, a private session
    bus with a mock `org.freedesktop.systemd1` whose `Environment` names a
    compositor, and a mock data-control compositor in `<run>`. It counts as
    on the desktop only when it runs in a transient user unit, and with no
    logind it has no display session: every on-screen unlock is
    `no_prompt` and every copy `no_display`.
    `tests/common/mod.rs` isn't a library: name the calls a harness copies
    from it (`Backends::real`, `authn::assume_origin` with the
    `Origin::desktop()` or `Origin::outside()` its `origin_on` picks, the
    sleep-hold observer, `serve_control`). `busctl --user` and
    `systemctl --user` reach the box's own session bus: give `busctl` the
    `--address` of a bus you started.
  - **One mock logind and one mock notification server** serve every
    workstream: phase 0 builds them once (`harness-buses/`), as a program
    that takes lines on stdin and prints each call with its time. The
    logind owns `org.freedesktop.login1` on the system bus (`GetUser`,
    `Inhibit` keeping the pipe's other end, `User.Display`, `LockedHint` and
    `Active` as properties that announce changes) and sends `Lock` and
    `PrepareForSleep` on a command. The server owns
    `org.freedesktop.Notifications` on the session bus (W5). Start a rig
    with `${DBUS_SESSION_BUS_ADDRESS:?}`: one that missed its address owns
    the box's real session bus.
  - The box's desktop is one for all: its session's lock state, its
    clipboard and its user service manager. Hold
    `flock /tmp/kpa-audit-desktop.lock` for any command that locks its
    session (`loginctl lock-session`), uses its clipboard (the live
    clipboard tests, `wl-copy`) or changes its user manager's environment,
    and put each back before you let go. A `wl-copy` a test starts goes on
    serving the clipboard and holds your output pipe open: send the run's
    output to a file, and end that `wl-copy` afterwards. Never suspend,
    hibernate, reboot or power off the box.
  - OpenSSH is the box's to use. Give `ssh` `SSH_AUTH_SOCK` on your scratch
    socket, `-F` with a config of your own and a `UserKnownHostsFile` in
    your work directory, and log in only to an `sshd` you started on
    localhost. `tests/ssh_forwarding.rs` does all of that for forwarded
    use. `ssh-add -h` reads `known_hosts` from the passwd home, which every
    workstream shares: run it in a mount namespace with a home of yours
    bind-mounted over.
  - The unit's sandbox can only be tested under a real user service
    manager: a transient `systemd-run --user --collect` unit running your
    own `kpa serve` (private buses, work-directory paths, scripts on stdin
    since `PrivateTmp=` hides the temp directory).
  - `kpa pick` as on the Mac: `FZF_DEFAULT_OPTS` and
    `FZF_DEFAULT_OPTS_FILE` set by you, a pty of your own, an in-process
    daemon with a clipboard of your own.
  - `kpa-browser-host` takes no setting: it connects under
    `$XDG_RUNTIME_DIR`, so start it with yours, as `tests/browser_host.rs`
    does. `kpa browser register` writes into the browsers' directories
    under `$HOME` and `$XDG_CONFIG_HOME`: run it under `env -i` with both
    set into your work directory, as `tests/browser_register.rs` does. A
    browser runs headless on a profile you made in your work directory.
- **Leave no processes behind, on either host.** Start every daemon under
  `timeout` (except an interposed one on the Mac, which Hosts says to start
  bare), and record its own PID under your work directory, not that of
  the `timeout`, `strace` or shell around it. Kill everything you started,
  by PID, including anything inside user namespaces you created, before
  you reply: private buses, `sshd`s, agents, mock compositors, browsers
  and the hosts they start as well as daemons. A run that skipped this
  left about 170 daemons running. Before finishing, the orchestrator
  sweeps both hosts for processes whose command line names the scratch
  path, and for a `wl-copy` on the box, whose command line names none,
  and on the Mac checks `pgrep -lf kpa` against the list it took in
  phase 0: the user's own `kpa serve` may be running, and is never to be
  stopped, signalled or connected to. On the box, leave its desktop
  (`greetd`, `sway`) and its services running. A `pgrep -f` or `pkill -f`
  pattern also matches the shell that runs it: never `pkill -f`, and leave
  your own PID out of a `pgrep -f`. Keep processes that must outlive a round
  (fuzzers) in a PID list of their own, so a cleanup loop doesn't take
  them.
- **Where a process starts decides whether it is on the desktop.** On the
  box, a process started over `ssh` sits in the SSH login's
  `session-N.scope`, outside the desktop; one started in the user service
  manager (`systemd-run --user`, with `XDG_RUNTIME_DIR=/run/user/$(id -u)`)
  sits in `user@<uid>.service`, on it while the desktop's session exists.
  On the Mac every process the audit starts is in the user's login
  session, so it is on the desktop while that session is on the console
  and unlocked, and outside it is reachable only in-process
  (`authn::assume_origin` with `Origin::outside()`). kpa puts a prompt on
  the screen only for a requester on an unlocked desktop it can see, so
  `kpa unlock` from anywhere else answers `no_prompt` unless it can ask on
  a terminal: give it `--tty` on a pty of your own (`script`). Test where
  prompts go in-process, with `assume_origin` and a `DisplayWriter`, not
  with the CLI.
- **Write the report as if it will be shared.** Reports are git-ignored
  (`docs/audits/`) while their findings are open, but they get passed to
  other agents and people. Mask absolute paths outside the repo (write
  `<scratch>/…`), hostnames, usernames, the box's instance id, addresses
  and the AWS account in pasted output. Use only fixture passwords. Write
  a hostile character as its code point (`U+202E`), never raw: before the
  report is done, scan it for control, format (bidi, zero-width, tag) and
  private-use characters. What
  the report says of the audited hosts (their bus policy, mounts, OS and
  tool versions, time zone) stays in the report: a fix's commit or pull
  request cites `F-nn` and states the defect in its own words.
- **Triage against the model, not against intuition.** An out-of-scope
  finding stays out of scope however alarming it looks (NG-1 especially).
  When the model itself seems wrong, that is a *model gap* finding, not a
  reason to re-rate.
- **A known gap or an unbuilt design is not a finding.** The model records
  the gaps it knows of (under G-3), and a doc says at the spot when what
  it describes isn't built yet. Check that the gap still stands and that
  what the doc says happens instead does happen, give the clause its
  status, and move on. A gap that has closed, or a "not built yet" that
  has been built, is a model gap: the doc is out of date. The reverse is
  a finding: a mechanism a threat's Response states (a ceiling, a
  deadline, a check) and the code lacks breaks the goal it serves, and is
  triaged at §9's level for that goal.

## Phase 0: setup (orchestrator, before fanning out)

1. Record `git rev-parse --short HEAD` and
   `git hash-object docs/threat-model.md | cut -c1-12`. The second is the
   threat model's content hash, which works even when the file is
   uncommitted. Both go in the report.
   If `git status --porcelain` shows changes to `src/`, `extension/`,
   `Cargo.*` or `docs/threat-model.md`, the audit covers the working tree,
   not the
   commit; say so in the report, and send the box the working tree's files
   (`git ls-files -z | tar -c --null -T -`) instead of the commit's.
   To audit a release whose docs PR hasn't merged, audit a local merge of
   `main` and that PR's head (they should touch disjoint files), record
   both commits, and put the checkout back afterwards.
   Record `pgrep -lf kpa` on the Mac too: whatever it lists before the
   audit starts is the user's, and stays as it is.
   Ask the user now, in one message, for what the audit needs from them on
   the Mac, since a message sent to you mid-run may not reach you before
   you finish: whether the copy tests may use their pasteboard (each copy
   replaces what they had there, and every `kpa serve` the audit starts
   clears a copy their own kpa made), whether a few real Touch ID sheets
   (and the `osascript` dialog) may go up for them to answer, a lockout
   among them (Touch ID then stays off until they type their password),
   and whether their screen may be locked a few times (their own kpa locks
   with it) and a scratch text window opened to see where keystrokes go.
   Each that they don't agree to leaves its clauses reasoned on
   macOS. The sheets, dialogs and locks run after the workstreams, when
   the user is at the Mac (Interactive checks on the Mac). The orchestrator
   passes the answers on to every workstream, in the user's words.
   Workstreams and verifiers run in the background, where a command that
   asks for permission is refused. If a permission rule in the settings
   (`permissions.ask`) covers `ssh` or another command the audit runs, ask
   the user in the same message to lift it for the run, and remind them to
   restore it when you finish.
2. **Bring up the box.** Find `<linux-host>`: the main checkout's
   `.claude/skills/security-audit/linux-host/`, or a worktree's
   (`git worktree list`), whichever holds `.agent/ssh_config`. Without one
   there is no box: ask the user whether to apply `linux-host/` (its
   README) or to audit without a Linux side. Start the instance if it is
   stopped (`aws ec2 start-instances`, then `aws ec2 wait instance-running`,
   with the agent's credentials as Hosts says), and wait for
   `ssh -F <linux-host>/.agent/ssh_config kpa-audit true` to answer. Check that
   no `kpa` runs there that an earlier run left, and that its disk has
   40 GB free.
3. **Resume, don't redo.** If `<scratch>/audit/RUN` exists on both hosts
   and its `commit` and `threat_model` lines match the values from step 1
   on both, a previous run was interrupted. Keep its setup and skip every
   workstream whose `w<n>.md` exists and has a "Checked, clean" section.
   Skip every finding that already has a verdict file in phase 2.
   Otherwise move any old `<scratch>/audit/` aside on each host and start
   fresh, writing `RUN` on each with two lines: `commit: <sha>` and
   `threat_model: <hash>`. Audits are long enough to hit usage limits, so
   resuming is the normal case, not an edge case.
4. Create `<scratch>/audit/` on each host, and send the box the audited
   tree:

   ```sh
   git archive <commit> | ssh -F <linux-host>/.agent/ssh_config kpa-audit \
     'mkdir -p ~/scratch/audit/tree && tar -x -C ~/scratch/audit/tree'
   ```

   Inside `<scratch>/audit/`:
   - `<run>`: a short private directory (mode 0700, under `/tmp` rather
     than `<scratch>`, so a socket's path stays under the OS's limit) for
     every socket, for `XDG_RUNTIME_DIR` on the box and for `HOME` on the
     Mac. Pass both hosts' paths to every workstream.
   - `target/`: the shared `CARGO_TARGET_DIR` for the audited tree and the
     crates that depend on it by path. Cargo serializes concurrent builds on
     its lock, so sharing is safe and saves recompiling `keepass` and the
     KDFs once per workstream. A copy of the tree doesn't share it (Rules).
   - `harness-buses/`: the mock logind and notification server (Rules).
   - `harness/`: a scratch crate depending on `kpa` by path (on the box,
     `~/scratch/audit/tree`), with `[profile.release] debug = true` (see
     `robustness-audit`'s Setup). Each workstream adds only its own
     `src/bin/w<n>_*.rs`. A workstream that needs another dependency
     creates its own crate, `harness-w<n>/`, rather than editing the shared
     `Cargo.toml`. Copy the repo's `Cargo.lock` into every crate built for
     the audit before its first build, and compare `cargo tree -i keepass`
     with the repo's: a fresh resolve picks newer versions than the ones
     kpa ships. `cargo build --locked` fails in a new crate with a copied
     lock (its own package is missing): build without `--locked`, and diff
     the other lock entries against the repo's. Export `CARGO_TARGET_DIR`
     for every build: `nix develop <tree> -c cargo build` run from a
     harness's directory builds into its own `target/` otherwise.
     `tests/common/mod.rs` has the in-process daemon to copy from:
     `daemon::build` with its own `Paths`, a `DisplayWriter` to set the
     display session, `authn::assume_origin` with `Origin::desktop()` or
     `Origin::outside()` to place requesters on or outside the desktop,
     and, on Linux, `auto_lock::Source::at` for a private bus. A daemon
     that must reach the box's compositor takes `DisplaySession::new` with
     seat0's real session id: `assume_origin` doesn't cover a socket the
     daemon connects to.
   - `fixtures/`: run `tests/fixture.sh ~/scratch/audit/fixtures` on the
     box, in the dev shell, which has the tools it needs, and copy the
     directory to the Mac (`box 'tar -c -C ~/scratch/audit fixtures' |
     tar -x -C <scratch>/audit`), so both hosts test the same files. A test
     that reads `tests/fixtures/` (the live clipboard tests, `cargo test` in
     a copy of the tree) needs them copied there. The script builds a
     database per concern, among them one with hostile entry text, one with custom
     fields and TOTP, one with SSH keys, and one with passkeys
     (`fixture-passkeys.kdbx`: throwaway ES256, EdDSA and RS256 keys made
     for the run; a passkey on a login entry that also holds a TOTP seed;
     one in an older client's attribute names with an unprotected key; one
     whose site id is protected; three entries kpa skips, a P-384 key, an
     RSA key of 1024 bits and a site id that is an IP address; a passkey
     held only in an entry's history, and one in the recycle bin. Its
     credential ids, user handles and keys are protected custom fields). No
     other database has a protected custom field or an entry history, and none
     has a `ProtectInMemory`-only value, an attachment that isn't a key,
     twin entries, an oversized title or a database whose XML fails to parse
     with embedded text, and none has what the browser
     socket reads beyond one `URL`: a `KP2A_URL*` field, a protected URL, a
     `BrowserHideEntry` mark, a login in the recycle bin. If you need a
     crafted database the script can't make, generate it from a *separate*
     crate with `keepass`'s `save_kdbx4` feature on, as `write_login_db`
     in `tests/common/mod.rs` writes the tests' logins. Turning that
     feature on in the harness would unify it into the audited `kpa` build
     and change the thing under test. The script's `pykeepass` writes each
     new `<String>` after `<Binary>` and `<AutoType>`, and an edited entry's
     `<History>` before its strings, orders that other clients write too
     and that `keepass` reads: keep them in the fixtures. Its `add_entry` fails on a title or username holding a double
     quote (it builds an XPath query): add the entry with a placeholder and
     assign `.title` after. It refuses `Password` as a custom field's key,
     and its XML library refuses the C0 controls but tab, CR and LF, which
     `keepass` may still accept (W5).
5. Build once on each host to warm the target dir:
   `CARGO_TARGET_DIR=<scratch>/audit/target cargo build --release`
   (prefix `nix develop -c` outside the dev shell; on the box, run it in
   `~/scratch/audit/tree`).
   Install `cargo audit` into the box's `<scratch>` too, and run it offline
   against a fresh clone of the advisory database, for the repo's lockfile
   and `fuzz/`'s. Build every fuzz target on the box, in a copy of the
   tree (`nix develop <copy>#fuzz -c cargo fuzz build`): CI builds neither
   `fuzz/` nor its lockfile, so a target that no longer compiles goes
   unseen. Hand W6 both results.
   The Mac's disk is the user's and may be nearly full: note `df -h` before
   the build, start no build on the Mac with less than 6 GiB free, keep
   the Mac's builds in the shared target dir (a copy of the tree in its own
   profile, as Rules says), and leave
   fuzzing, kpa's own test suite and anything that builds many crates to
   the box. On the Mac, run only the tests a check is about, after reading
   what they start: a test whose daemon copies or spawns `kpa serve`
   reaches the pasteboard, the menu bar or the screen's lock state.
6. Re-read §6 and §7 of the threat model. Assign every `G-` and `T-` to a
   workstream using the table below. Anything the table doesn't list goes
   to W6. Don't drop it. Code that the ownership paragraphs below place
   nowhere (a feature newer than this skill) gets an owner too, named in
   every prompt. When the user narrows the audit (a release, the changes
   since a tag), give each workstream a focus list: the files and docs in
   its area that changed (`git diff --stat <base>..<commit>`). It spends
   most of its effort there and still gives every clause in its scope a
   status on each OS.
7. Write what every workstream needs to `<scratch>/audit/RUN-NOTES.md`:
   both hosts' paths and `<run>`s, the `box` function, the user's answers
   in their words, the ownership calls and focus lists, the phase 0
   results (`cargo audit`, the fuzz build, a dependency tree that
   differs), and the processes that were the user's before the audit.
   Your own context may be summarized mid-run: write each decision you
   make from here on (a triage call, a workstream sent back, an
   interactive check to run) to `<scratch>/audit/triage.md` as you make
   it, and work from that file.

## Phase 1: fan out

Launch all nine workstreams **in one message**, as parallel
`general-purpose` subagents with `model: "opus"`. Every subagent of the
audit (workstreams, verifiers, the judging subagent, a report writer) runs
on Opus, which the user asked for: a default subagent model can be a
smaller one. Give each this prompt, filled in:

> You are workstream W<n> (<name>) of a security audit of the kpa repo at
> <repo>, on Linux and macOS. Read `docs/threat-model.md` in full, then
> `.claude/skills/security-audit/SKILL.md`: its Hosts and Rules, the
> "Finding record" section, "Interactive checks on the Mac", and your
> workstream's section, then `<scratch>/audit/RUN-NOTES.md`. Your scope:
> <IDs>, and focus on <focus list>. The user said, of the Mac: <their
> answers, in their words>.
> The shared setup is ready on both hosts. On the Mac:
> `CARGO_TARGET_DIR=<scratch>/audit/target`, harness crate at
> `<scratch>/audit/harness`, fixtures at `<scratch>/audit/fixtures`, and
> the short runtime directory at `<run>`. The Linux box answers to the
> `box` function in Hosts, with `w<n>` as its `<id>`, with the tree at
> `~/scratch/audit/tree`, the same layout under `~/scratch/audit/`, and
> `<box-run>`. Work under `<scratch>/audit/w<n>/` on each host. Write your
> findings, as finding records numbered `W<n>-01`, `W<n>-02`, …, to
> `<scratch>/audit/w<n>.md` on the Mac, each as soon as you have
> confirmed it, so that an interruption loses little. Never raise a Touch
> ID sheet, an `osascript` dialog or a screen lock yourself: prepare it as
> an interactive check. Follow the records with a "Goal status"
> section, one line per goal clause in your scope, with a status for each
> OS (`G-n.m: Linux holds, macOS partial — verified/reasoned — evidence`;
> a status is holds, broken, partial, not implemented, not checked, or n/a
> for a clause the OS doesn't make), then a "Not tested" section, a
> "Handed off" list, a "Skill notes" list (where the skill was unclear,
> wrong or out of date), and a "Checked, clean" list written last (its
> presence marks the file complete). Reply with at most ten lines: counts
> by bucket and severity, plus anything you couldn't test and why. Do not
> edit the repo. Do not write the final report.

| WS | Name | Goals | Threats | Boundaries |
| -- | ---- | ----- | ------- | ---------- |
| W1 | Sockets and uid isolation | G-2, G-11 | T-1, T-2, T-14, T-15, T-21 | TB-1, TB-8, TB-9 |
| W2 | Secret flow and persistence | G-3, G-4, G-6 | T-4, T-5, T-9, T-22, T-24 | TB-5, TB-7 |
| W3 | File input and database integrity | G-1, G-8, G-9 | T-3, T-11, T-12, T-17 | TB-2 |
| W4 | Lock lifecycle and prompt routing | G-5, G-12, G-18 | T-8, T-10, T-19, T-30 | TB-6 |
| W5 | Clipboard and entry content | G-7, G-10, G-4.8, G-19 | T-6, T-7, T-13, T-16, T-31 | TB-3, TB-4 |
| W6 | Claims and model gaps | all (cross-check) | T-18, anything unassigned | all |
| W7 | SSH agent policy | G-13, G-14, G-15 | T-20, T-23, T-25 | TB-8 |
| W8 | Browser surface | G-16.1 to G-16.4, G-3.7, G-4.6, G-5.9, G-12.6 | T-26, T-27, T-28 | TB-9, TB-10 |
| W9 | Passkey sign-in | G-17, G-3.8, G-5.10, G-12.7, G-16.5 to G-16.7 | T-29, and the passkey parts of T-5, T-13, T-18, T-23, T-25, T-26, T-28 | TB-9, TB-10 |

All three sockets are W1's as transports: who may connect, and what
malformed traffic does. What the agent signs, for whom and after which
prompt, is W7's. What the browser socket matches, answers and unlocks, the
host's relay, `kpa browser register` and the extension are W8's, and so is
what another workstream's goal says of them: the clauses in W8's row, and
the browser's part of G-1, G-4.1, G-5.2, G-10 and G-11 (the manifests, a
fill's log line, what counts as activity, the popup's and the password
prompt's text, the host's frames). The other workstreams hand those off.
Passkey sign-in is W9's, wherever it runs: what `passkey_sign_in` checks,
signs and asks, the cache of hashes, `kpa passkeys`, the passkey scripts of
the extension and the passkey part of every goal W8 and the others share
(the sign-in's log line, what counts as activity, its prompts' text, the
fuzz target `passkey_entry`). W8 hands those off too, and W9 hands back
whatever it finds that isn't about a passkey.
Quick unlock (`src/password_cache/`, `src/password_unlock/`, each front
end's `quick_unlock_tests.rs`: G-18, G-5.12, T-30, the sheet's gate in
G-12.8) is W4's; where the password's plaintext, ciphertext and key live
(G-4.7, G-6, G-3.1) is W2's, and the other front ends only read their gate
before a sheet. Notifications (`src/notify/`, each front end's notice,
ASM-13) are W5's, and the others hand off what they see. Lock causes
(`src/lock_cause.rs`, `src/databases/observer.rs`) are W4's, and
`src/spawn_gate.rs` and the descriptors a child inherits W2's.
What reaches a child's command line, its environment or a file is W2's,
for `kpa pick` as for the prompts, and so is a terminal a request passed
reaching a child. How text looks once it is shown is W5's, in `kpa
pick`'s list and in a prompt's message, for database text and request text
alike. Entry icons are W5's on the control socket (`src/icons/`, `list`'s
`icon`, the `icons` request) and W8's on the browser socket and in the
popup; the rest of G-3.4 is W2's. G-10's bound on what an unlock may
take of memory is W3's (it is file input), and what a request costs once
the database is open (an `icons` answer) is W5's.

A subagent's reply may never reach you. A workstream is done when its
`w<n>.md` has its "Checked, clean" section, and a verifier when its
verdict file exists: watch for the files and read the results from them.
Launch the subagents unnamed. Read each file's "Not tested" list when it
completes: an in-scope check skipped for a reason the Rules don't give
goes back to that workstream (resume it with what to run), not to the
report's limitations.

## Workstreams

Each section lists where to look and the methods that have found real bugs
here before. They are starting points, not the limit of scope: test every
"in scope" clause of your threats.

A section's checks run on the box, with Linux's methods. The **On macOS**
list at its end is the Mac's part, and Hosts says which checks run on
both. A clause the Rules keep the Mac from testing is reasoned there, and
its goal status says so.

### W1: Sockets and uid isolation

- Every socket is bound by `bind_socket` in `src/socket/`. The control
  socket's default path is resolved in `src/main.rs`, the agent's in
  `config::SshAgentConfig::socket_path`, the browser's by
  `frontends::browser::socket_path`, fixed under `$XDG_RUNTIME_DIR`. Test
  each with `$XDG_RUNTIME_DIR` unset, empty, relative, pointing at a
  world-writable dir, and at a dir owned by another uid you can simulate
  (`unshare --user --map-users=auto` gives a kernel uid the daemon's peer
  check sees as another user's). For another kernel uid, run
  `unshare --user --map-users=auto --map-groups=auto --map-user=0
  --map-group=0 --mount`, bind-mount a scratch directory to make it
  reachable, then `setpriv --reuid=1 --regid=1 --clear-groups` (needs
  subuid ranges). On the box, `sudo -u other` is a real other uid, simpler
  and exact; `other` can't enter `<run>` (mode 0700), so give its cases a
  directory of their own under `/tmp`. Test a
  pre-existing path that is a symlink, a regular file, a live socket, or a
  dead one. Test the parent directory's mode and creation, and a
  user-supplied `--socket` and `ssh_agent.socket`.
- The bind-then-chmod window: check the umask around `bind`, and whether
  any socket is ever briefly connectable with wider permissions
  (`strace -f -e trace=bind,chmod,fchmod,umask`).
- Peer checks: the daemon's on every socket (`src/authn/`,
  `authz::may_connect`), and the CLI's and the browser host's on whoever
  answers at the path they connect to.
- Network surface: run the daemon on a fixture, then
  `ss -xlp; ss -tunap | grep <pid>`, and `strace -f -e trace=network` across
  unlock/list/lock and a signature. Also look for any abstract-namespace
  (`@`) address.
- Control and browser protocol abuse (`src/transport/` serves both): a line
  of exactly 64 KiB and one byte over, no newline, a slow drip under the 5 s
  deadline, more than the connection cap at once (does the next client get
  refused or hang?), invalid UTF-8, deeply nested JSON, unknown `v`,
  duplicate keys, and a client that never reads its response. A request
  can pass a descriptor: send one that isn't a terminal, two, and more
  than the control buffer holds. Measure whether one abusive client
  starves a well-behaved one.
- Agent protocol abuse (`src/frontends/ssh_agent/`: `serve.rs`, `wire.rs`,
  `bind.rs`, `classify.rs`): a frame of exactly 256 KiB and one byte over,
  a frame that stalls after its first byte, a connection that sits idle,
  a client that never reads, more connections than the cap, more forwarded
  ones than theirs, more bindings than a connection may hold, unknown
  messages and extensions. A session-bind's host key or host certificate
  and its signature are an SSH server's to choose (ACT-12), and a
  forwarding host sends binds of its own (ACT-11): send malformed,
  oversized and mismatched ones, a certificate larger than the daemon
  keeps, and time the verification. A host certificate's CA signature is
  checked only when a signature names the host from `known_hosts`: time
  it with that read, below. Fill what requests leave behind: pending
  requests, forwarded approvals, forwarding sessions. Time a signature on
  a bound connection
  against a large `known_hosts`, which is read for each, and check that
  the read holds up neither other clients nor a lock. Run the fuzz
  targets in `fuzz/` for a bounded time (`nix develop .#fuzz`), all but
  `browser_host_frames`, which is W8's, and `passkey_entry`, which is W9's.
- T-15 is split: what a process holding only the agent socket gets is
  W7's, and what the tray shows a session-bus peer is W4's. Here, check
  that nothing else reaches any socket.

**On macOS** (`src/paths/macos.rs`, `src/authn/macos/`):

- The socket directory and the browser socket come from `$HOME`: test it
  unset, empty, relative, a world-writable directory, and a home long
  enough that a socket's path is 103 bytes and 104. A directory of another
  owner takes root to make: reason that case, which the box verifies for
  the shared code. Every pre-existing-path case of the list above, under a
  scratch home's `Library/Application Support/kpa/`.
- The daemon reads the peer's uid (`getpeereid`) and its audit token
  (`LOCAL_PEERTOKEN`) once, when it accepts: a peer that exits before
  that, one that `exec`s another program after connecting, and one that
  hands its connection to a child. What the command name then says is
  T-25's, and the box tests a peer of another uid.
- Network surface: `lsof -a -p <pid> -i` and `lsof -a -p <pid> -U` on your
  own daemon; interpose `socket`, `bind`, `connect`, `chmod`, `fchmod` and
  `umask` on a plain build for the bind-then-chmod window.
- The descriptor-passing cases, the line and frame caps and the connection
  caps run on both: a Mac's socket buffers and `SCM_RIGHTS` limits differ
  from Linux's. A Mac's listen backlog is 128, so a tight connect flood
  sees `ECONNREFUSED` before kpa's own cap: count those apart from what
  kpa refuses.

### W2: Secret flow and persistence

Follow every password, keyfile byte, protected field, TOTP seed and private
key from entry to rest, and check where each ends up against the table at
the head of §6.

1. **Map the lifecycle first**, before any test. Entry points: the password
   prompt program's stdout pipe (`src/prompt/program.rs`), a terminal a
   request passed (`src/prompt/terminal.rs`), keyfile bytes, the decrypted
   database, and the private keys the agent parses out of attachments
   (`src/ssh/keys.rs`, `src/frontends/ssh_agent/agent/`), and a passkey's key
   read from its attribute (`src/passkeys/find.rs`, `key.rs`). Database content is
   read only through `Open`'s and `Entry`'s methods in
   `src/databases/mod.rs`, and nothing outside `src/databases/` names
   `keepass`: start from those call sites, and treat an exception as a
   finding. List every copy (`clone`, `to_owned`, `to_string`,
   `String::from`, `format!`, serde) and every sink (stdout, stderr, both
   sockets, identity comments, the log, error `Display`, protocol `detail`
   fields, panic messages, a prompt's message, a child's argv and env, the
   key cache). A signature that takes `&str` for a secret forces its
   caller to hold an unzeroizable `String`, so flag the signature as well
   as the call.
2. **Heap-residue scan** for G-6. Scan the process's own writable mappings
   (`/proc/self/maps` rw regions via `/proc/self/mem`) before unlock, while
   unlocked, and after lock. Use four needles: a protected field, an
   unprotected field, the master password, and a private key's bytes once
   it has signed (an SSH key's, and a passkey's too: W9 drives the sign-in,
   W2 owns the scan). **Pre-allocate the scan buffer and the maps string
   before the database is loaded, and do a warm-up scan.** A scanner that
   allocates while scanning reuses the very chunks it's looking for, which
   produces false "cleared" results. A scan alone can't say whose copy
   it found: a `#[global_allocator]` that zeroes each new block and
   searches each freed one for the needle, with a mode that records
   without allocating, says which code freed it. A scan after the lock is
   unreliable (glibc reuses and trims freed blocks): the scan at free
   time, with allocation and free stacks, is authoritative. A freeing
   frame doesn't say who made a copy, so record the allocation stack too.
   A run on the real allocator blames whoever last freed a reused block: use
   it only for what is left after a lock. Validate the detector against the
   documented old-versions exception before trusting a clean result. A hook
   inside the process changes what it measures (a preload hook with a
   thread-local moved every thread's stack, and showed a copy the unmodified
   binary lacked), so run the check on the unmodified release binaries too:
   the flake's package, a plain `cargo build --release` and the release
   workflow's musl build, which differ in allocator, stack handling and
   layout. Probe from outside the process (a `bpftrace` uprobe on `free`, or
   a root scan of the real `kpa serve`'s `/proc/<pid>/mem`), at several
   stack layouts (the environment's size, a small thread-local added), and
   give each result as n of m runs. Arm the free-time hook before the
   unlock: one armed later sees only what is still live. A key's needles
   include the forms its crate keeps it in: `rsa` holds `p` and `q` as
   little-endian 64-bit limbs, so search for the big-endian bytes
   reversed too. Classify each surviving
   copy as kpa-owned (G-6, in scope, however the bytes got into the
   block, a move that copied stack residue into its padding included) or
   inside `keepass` or `ssh-key` (NG-4, hardening at most). Bytes left on
   a thread's stack are NG-4's. To tell padding from a field, compare the
   hit's offset in the block with the field's (`addr_of!` differences),
   and scan the value before the move. What a stack held depends on the
   calls before, so a reproduction runs the unlock-time decode first.
3. **De-protecting getters.** In `keepass`, `Entry::get` and therefore
   `get_title`/`get_username`/`get_url` call `expose_secret()` on
   protected values. `Value`'s `Clone` re-exposes the value, its
   `Serialize` writes plaintext, and `DatabaseKey` derives `Debug`. Build a
   `Database` in memory with `Value::protected` on non-password fields and
   run kpa's own `list` path against it. No fixture file is needed.
4. **Error text.** Check whether library parser text (which can embed
   decrypted content) ever reaches a client, stderr, or a log. Grep the
   dependency for `format!` inside error constructors.
5. **Persistence.** Confirm `PR_SET_DUMPABLE=0` takes effect before the
   config is read or any unlock, in the daemon and in a CLI process
   (`grep Dumpable`-equivalent: call `prctl(PR_GET_DUMPABLE)` from the
   harness, or check that `/proc/<pid>` files become root-owned). Don't
   crash a process to see whether it dumps core: the host may keep the
   core. kpa is non-dumpable, so `strace` on it prints pointers, not paths,
   and `/proc/<pid>/fd` is unreadable: trace it as root
   (`sudo -n strace -u audit -f -y …`), under `unshare -Ur`, or trace the
   in-process harness. Check that nothing writes secrets to a
   file. The files kpa creates besides its sockets are the key cache and the
   passkey cache: read what an unlock wrote in each, and its mode (what the
   passkey cache may hold is W9's to judge).
6. **What the prompt children get** (T-24). Look at the environment, fds
   and argv of the password prompt and of the confirm prompt. The message is
   in `KPA_PROMPT_MESSAGE`, the data behind it in `KPA_PROMPT_DATA`, and
   neither in an argv that kpa builds; a wrapper that copies one onto a
   command line is the residual T-24 accepts, not a finding. Check that
   the data holds nothing of A-2. A terminal a request passed is not
   inherited.
7. **The log** (G-4). Run every operation, signatures included, at `debug`
   against a database whose titles, usernames, URLs and field values are
   recognizable strings, then search the log for them. G-4 names the few
   things a line may carry. A signature's line names its hosts, which are
   not assets.
8. **`kpa pick`** (G-4, T-5, T-24;
   `src/frontends/control/client/pick/`). It runs `fzf` twice when the
   user asks for a field by name: record both runs. With a recording
   `fzf` and under `strace -f -e trace=execve,openat,creat`, look at what
   each `fzf` gets on its argv, in its environment and on its stdin, and
   at every file the run creates: nothing from a database on a command line,
   no file from kpa. Then with the real `fzf`, set a `--history` file and
   a `--preview` that leaves a mark and a `--listen` port, through
   `FZF_DEFAULT_OPTS` and through `FZF_DEFAULT_OPTS_FILE`: the history stays
   empty, the preview never runs and no port opens. Read the line it prints and its errors for
   anything beyond the entry's title and database.
9. **Where a `copy` lands** (G-3). With the in-process daemon, place the
   requester on and outside the desktop, against a display session that
   is absent, locked, unlocked and inactive. `copy` offers only on the
   desktop of an active, unlocked session, and fails with `no_display`
   before the clipboard is touched anywhere else. `status`'s `can_copy`
   says the same for the requester that asked. Change the display session
   after reading it: `copy` follows the session, not the hint.
10. **Quick unlock's memory** (G-4.7, G-6, G-3.1). Where the password's
    plaintext, ciphertext and key stand after a seal, a recall, the TTL's
    end and a lock, with step 2's scan, through an in-process daemon
    (`password_cache`'s `cancel` and `prompt` are private). The real recall
    is one interactive check.

**On macOS** (`src/hardening/macos.rs`, `src/prompt/default_secret/macos.rs`,
`nix/hm-module.nix`):

- **Persistence.** The daemon and every CLI process set both limits of
  `RLIMIT_CORE` to zero, and `PT_DENY_ATTACH`, before the config is read or
  anything unlocks. Read the limit from inside the process, as
  `tests/hardening.rs` does, and the order from the code and the
  interposed calls of a plain build. Never attach a debugger to check
  `PT_DENY_ATTACH`, and never crash a process: macOS keeps a crash report
  of it under the real home. The key cache and the passkey cache are under
  the scratch home's `Library/Caches/kpa/`: their modes and what an unlock
  wrote.
- **Heap residue.** The allocator is libmalloc, which reuses memory
  differently from glibc: run the `#[global_allocator]` hook on the Mac
  too, and for the scan walk the process's own writable regions with
  `mach_vm_region_recurse` in place of `/proc/self/maps`. Keep the walk's
  `depth` from one region to the next, raising it only on a region whose
  `is_submap` is set: one reset to 0 each time re-enters the shared
  cache's submap forever. Another process's heap (the browser host's)
  takes `task_for_pid`, which needs root or a debugger: that scan runs on
  the box only.
- **The `osascript` prompt**, the password prompt when `password_prompt` is
  unset: what the child gets on its argv, in its environment and on its
  fds, and that the message reaches the script through the environment,
  never spliced into it, with a scripted prompt standing in for the
  dialog. The dialog itself, if the user agreed to one, is an interactive
  check: a hostile database name, the fixture password typed, and a
  search for it in the debug log after.
- **The log.** The launch agent writes kpa's stderr to
  `~/Library/Logs/kpa.log` (`nix/hm-module.nix`): what a line may carry is
  G-4's on both, and the file is at rest. Reason its place and mode from
  the module; never load the agent.
- **Where a `copy` lands.** Step 9 in-process on the Mac too: the desktop
  there is the daemon's own audit session while it has graphic access, is
  on the console and is unlocked (G-12.8).

### W3: File input and database integrity

- **G-1.** Run unlock, list, lock and a signature under
  `strace -f -e trace=openat,open,creat,rename,renameat,renameat2,unlink,unlinkat,mkdir,mkdirat,link,linkat,symlink,symlinkat,truncate,ftruncate,flock,fcntl,chmod,fchmod,fchmodat,utimensat,write`
  against fixtures in a directory you snapshot before and after
  (`find -printf '%p %m %i %A@ %T@ %C@ %s\n'`). Any open with write
  intent, any new file, any changed modification or change time, and any
  fd on the database that outlives the read is a finding. `-y` splits a call
  (`<unfinished …>`): count closes by path, not opens. A read moves the
  access time as the mount's options say (`mount` lists them on Linux and
  none on APFS: try an access time older than the modification time and one
  newer, which differ): record it, as hardening at most, since G-1 forbids
  writes and a read is none. The key cache is the one file kpa creates: check that
  it lands under the cache directory, wherever the database is. Confirm in
  `Cargo.lock`/`cargo tree -e no-dev,features` that `keepass` is built
  without save support.
- **G-9.** Follow `robustness-audit` checks 1–5: unsafe inventory
  including the dependency tree (`rust-argon2` has `unsafe` driven by KDF
  parameters), panic inventory, recursion depth on a 2 MiB thread stack,
  header and KDF values that drive loops or allocations (are they
  authenticated *before* use?), and mutation fuzzing with a per-iteration
  timeout. A header edit only gets past the unkeyed header hash if you
  recompute it after each mutation, and skip headers above about 2^20 AES
  rounds, which meet the ceilings and look hung. List every format the
  parser accepts, not only the ones kpa documents, and open one of each.
  Open documents that other clients write, with their elements in another
  order than the fixtures' (`pykeepass`'s, KeePassXC's, Strongbox's), and
  test each patch release of a newer `keepass` line a fix would move to. Also test that
  one database's crafted file cannot affect another database's state in
  the same daemon. A passkey entry's attributes and key are file input
  too, but W9 tests them. A time the model states (T-11's KDF ceiling)
  depends on the machine: measure it on both hosts, and give each result
  with the host's CPU and its load while it ran.
- **G-8.** Change the file between unlock and the next request in every
  way a sync tool might: atomic rename, in-place rewrite at the same size,
  a rewrite followed by `touch -d` to restore the mtime, a same-second
  write against filesystem mtime granularity, a hardlink swap, a delete,
  and a store through a writable shared mapping to a page already dirty
  when kpa read the file (the kernel moves mtime and ctime only on the
  first write fault after writeback, not on later stores, `msync` or
  `munmap`, so only the content check sees it). Follow each with a
  `list`, a `status` and a signature. Note the
  order of `stat` versus read at unlock time: a change that lands between
  the two is a TOCTOU.
- **T-17.** Nothing addresses it: record its current state.

**On macOS.** The parser is the same on both, so G-9 runs on the box.
G-1 and G-8 run on both:

- **G-1.** Snapshot the database's directory before and after
  (`stat -f '%N %p %i %Fm %Fc %z'`, and `xattr -l`, since an extended
  attribute is a write too), and interpose `open`, `openat`, `rename`,
  `renameat`, `renamex_np`, `unlink`, `mkdir`, `link`, `symlink`,
  `truncate`, `ftruncate`, `flock`, `fcntl`, `chmod`, `fchmod`, `utimes`,
  `setattrlist`, `clonefile` and `write` on a plain build. AppKit finds the
  home in the user database whatever `$HOME` says: list the names, never
  the content, of the files in the real `~/Library/Preferences` and
  `~/Library/Saved Application State` that mention kpa, before and after a
  spawned `kpa serve`.
- **G-8.** Each file change on both: timestamps, and how `stat` and a read
  interleave, differ between APFS and the box's ext4. Add the swaps sync
  tools make on a Mac: `renamex_np` with `RENAME_SWAP`, and an edited APFS
  clone (`cp -c`) renamed over the database.

### W4: Lock lifecycle and prompt routing

- **Races.** Lock during an in-flight unlock (while the prompt is open,
  and during the KDF), a double unlock, and lock-all against a concurrent
  `list`, `copy` and signature. A request served or a signature made after
  lock, or an unlock installing after a lock, breaks G-5. Use a fake
  prompt program that sleeps, so the timing is deterministic. A
  compositor of your own, speaking the data-control protocol to kpa's
  real backend, lets these run without the desktop's clipboard. For a lock
  that lands while a `copy` is in flight, one that asks for a paste at once
  shows whether the secret is still served.
- **What a lock ends.** Clipboard offers, approvals, pending requests, the
  agent's private keys and any prompt in flight, for every kind of lock:
  explicit, idle, screen lock, suspend, a lost watch, a file found
  changed. On suspend, check that they are gone before the sleep inhibitor
  is released.
- **Idle timer.** G-5 names the activity that resets it. Check that
  nothing else does (a failed, malformed or `status` request,
  `ssh_pending`, `ssh_approve`, `ssh_grants`, listing identities, a
  refused signature, a forwarded one), and that the timer is per
  database.
- **D-Bus and logind** (`src/frontends/auto_lock/`). On a private bus with
  a mock logind, as `tests/logind.rs` runs one: signals from a peer that
  doesn't own logind's name, sent straight to kpa's connection, one at a
  time and as a flood, while the watch subscribes and while the display
  session changes (hold the mock's answers back until the flood is queued
  behind them, so the timing is deterministic; the queue holds 64
  messages); a subscription that drops and comes back, also in the middle of a
  suspend, and a database unlocked while there was none;
  `PrepareForSleep(true)`; a display session that changes. On the system
  bus the sender can be another uid (TB-6). A spoofed signal that only
  locks is out of scope (NG-7). Then against the box's real logind: a
  `kpa serve` started in its user service manager (on the desktop) with no
  private system bus, and `loginctl lock-session` of the desktop's session,
  under the desktop lock (Rules); unlock it again with
  `loginctl unlock-session` before you let go.
- **The tray** (`src/frontends/tray/sni.rs`). Introspect what it exports
  (`busctl --user introspect`, on a session bus of your own), and test
  whether any method can unlock without a prompt, read entry data, or
  *suppress* a lock. T-15's residual says what it may show.
- **Prompt routing** (G-12, T-19; `src/authz/` and each front end's own
  `authz`). Four prompts can be raised: the password prompt from the control
  socket, from the tray and from the agent, and the agent's confirm
  prompt. Try each with a requester on and outside the desktop, against a
  display session that is absent, locked, unlocked and inactive, and with
  a screen lock landing just before and just after the prompt goes up. For
  the terminal prompt (`src/prompt/terminal.rs`): a descriptor that isn't
  a terminal, the requester leaving, a hang-up, and the terminal's modes
  after each way out. The browser's password prompt is W8's and a passkey's
  prompts are W9's.
- **Quick unlock** (G-18, G-5.12, T-30, G-12.8's gate; `src/password_cache/`,
  `src/password_unlock/`). Policy and races run in the crate's tests, on the
  fake enclave of `password_cache/testing.rs` (a scripted touch per sheet,
  `while_up` to run a hook while one is up) and each front end's
  `fixture_with_quick`. Land a lock at each point: while the sheet is up,
  waiting for its turn in the prompt queue, and between the database opening
  and the seal. Cover all four front ends (the agent has no
  `quick_unlock_tests.rs`), and say what the password does after each touch
  outcome. Compare the clocks the TTL reads (`Moment` counts a sleep,
  `Instant` doesn't) and try a TTL `Config::parse` accepts and
  `Config::validate`, which `load` runs, refuses. On the Mac, read a real
  key's attributes (access control biometry-current-set with private-key
  usage, not permanent): it raises no sheet. A real miss, a lockout and a
  lock during a sheet are interactive checks: one script for the sheets and
  one pair for the screen lock.
- **Not built yet** is a goal status, not a finding, where the docs say so
  at that spot (see Rules). A feature the docs present as built and the
  code lacks is a finding.
- **A prompt program that closes its output and stays** (G-5.5, G-5.6,
  G-6), for each prompt, across a lock and the timeout.

**On macOS** (`src/frontends/auto_lock/macos/`,
`src/frontends/tray/macos/`, `src/prompt/device_check/route.rs`,
`src/daemon/macos.rs`). The triggers come from the user's own session,
which the Rules keep the audit from driving.

- **Each trigger, reasoned** (G-5.1, G-5.11, T-10): the session dictionary
  read at start and every second (locked, `kCGSSessionOnConsoleKey`), the
  screen's lock and unlock notifications, the session resigning, and the
  will-sleep message, acknowledged only once every database is locked.
  Follow each one missing, late, repeated or out of order, and a daemon
  started with no graphic access, which watches nothing. Any process of the
  session can post a distributed notification (T-10): read what one named
  like the screen's does when another process posts it, and whether any
  notification can unlock or hold back a lock. A spoofed one that only
  locks is NG-7's. Never post one.
- **A real lock**, only if the user agreed to it, as an interactive
  check: a spawned `kpa serve` with a fixture unlocked, a password prompt
  up, an approval pending and, with that agreement too, a copy on the
  pasteboard; then the lock. Everything ends, as on Linux. Check in the
  daemon's log that it saw the lock: if it didn't, the Mac doesn't lock
  when its display sleeps, and the clauses stay reasoned. One lock
  exercises the screen's lock notification and the session dictionary's
  locked flag (whichever kpa sees first); the session resigning, a wake
  and the will-sleep message stay reasoned.
- **Prompt routing** (G-12.8): in-process, each prompt and the device
  check against a display session that is absent, locked, off the console
  and unlocked (a `DisplayWriter`), for a requester on and outside the
  desktop (`Origin`). Which approval asks where (`route.rs`): a reader, no
  reader, a check that can't be made, `device_check` unset or `false`.
- **The tray** has no bus: read what the menu shows and what each item
  does (an unlock from it goes through the routing above), and that none
  reads entry data or holds back a lock. Reading the menu on screen takes
  the Accessibility permission or a screenshot of the user's screen, and
  the audit takes neither.
- **Races.** The idle timer and the lock races are shared code, run on
  the box. The Mac's own: a lock that lands while a copy waits for the
  main thread (`main_thread::run`), and a sleep that comes during an
  unlock.

### W5: Clipboard and entry content

- **Clipboard** (`src/clipboard/`): check the offered MIME types for the
  `x-kde-passwordManagerHint: secret` tag on every copy path, expiry
  timing, expiry after another client replaced the selection (must be a
  no-op), an offer outliving its database's lock, and what the compositor
  check refuses: a socket outside the runtime directory, served by another
  uid, or from outside the desktop. The live tests
  (`cargo test --test clipboard -- --ignored`) take the box's desktop
  clipboard: run them in the user service manager, where they find the
  compositor, under the desktop lock (Rules), from a copy of the tree
  with the fixtures in its `tests/fixtures/` and the test binary built
  beforehand:
  `flock /tmp/kpa-audit-desktop.lock systemd-run --user --collect --wait --pipe -p WorkingDirectory=<copy> -E PATH=/run/current-system/sw/bin <test binary> --ignored --nocapture`.
- **Entry content as data.** Build databases whose entries hold ESC/CSI/OSC
  sequences, BEL, `\r`, `\n`, NUL, C1 controls, bidi overrides, invalid
  surrogates, a JSON-looking string, and 1 MiB titles. No entry can be
  built in memory from outside the crate, so they are database files.
  pykeepass can't write the C0 controls but tab, CR and LF (XML 1.0
  forbids them), but `keepass` parses with quick-xml, which may take them
  raw or as character references: write those from a separate crate
  with `save_kdbx4` (phase 0's fixtures), or edit the XML and re-encrypt
  it, and record which open. What opens is what a crafted database (ACT-3)
  can show, and needs the same tests. Run them through every place
  entry content is shown: `list` and the CLI's actual terminal output,
  the lines and the header `kpa pick` gives `fzf` and the sentence it
  prints after the copy,
  `kpa ssh keys`, `kpa ssh pending` and `kpa ssh grants`, an SSH identity
  comment (`ssh-add -l`), a prompt's message and its data (a scripted
  prompt that records `KPA_PROMPT_MESSAGE` and `KPA_PROMPT_DATA`), and the
  log. Raw control bytes reaching a terminal or a prompt break G-10. Check
  whether framing can be broken and whether `copy` addressing can be
  confused by duplicate titles or UUIDs across two databases. A passkey's
  site and account text are W9's.
- **What `kpa pick` copies** (T-13). The entry and field are those of the
  line the user chose. Try titles, usernames and field names that hold a
  tab, a newline, an index of their own or a whole look-alike line, two
  entries that show the same, and an `fzf` that answers with a line it
  wasn't given, an index out of range, or a key `pick` didn't ask for.
  T-13's residual says what a title may still imitate.
- **Attachments as keys** (T-13). An attachment that starts like an
  OpenSSH private key is parsed when a database that serves keys unlocks,
  and on `ssh_keys`. Feed the scan truncated, oversized and malformed
  ones, and watch the unlock they run in.
- **Request text and host names as data.** A database name, a login's
  user, an `SSHSIG` namespace and the requester's command name are shown
  too, and so is the name a host goes by, from a `known_hosts` line or a
  host certificate's principal: put the same hostile strings in each.
  Entry icons need a database whose entries keep their `IconID` and `Times`:
  one cut down to `UUID`, `CustomIconUUID` and `String` is `corrupt`.
- **Notifications** (G-4.8, G-19, T-16, T-31, ASM-13; `src/notify/`, and the notice
  each front end hands it beside its log line). Never post on the user's
  screen: use a private session bus, phase 0's mock server and a daemon
  under `env -i`.
  - **The server** answers late, never, with an error and with a wrong type,
    for each of `GetCapabilities`, `Notify` and `CloseNotification`. Try one
    the bus starts on the first call (a service file), one whose first start
    fails, an owner of the name that changes between calls, and none. Hold
    it for more than two minutes, then let it recover, to see the queue.
    Log the time of every call: `GetCapabilities` is asked at each post, and
    the gaps between it, `Notify` and `CloseNotification` are where an old
    state gets acted on. Advertise `body-markup` and don't.
  - **Each use of each kind** (`ssh`, `passkey`, `fill`, `copy`; `when` both
    ways; `kinds` empty and with an unknown name): the notice against the
    log line of the same use, fact by fact, and a headline alone while the
    display session is locked or unknown. Each lock cause of `auto_lock`
    with a use in flight, against the mock logind: what is still shown
    after, and what a use posts after the take-down. Hostile strings in a
    body.
  - **The cap** (about six a minute): more than 64 posts take 11 minutes, so
    run that detached and use a fresh daemon for every other try. Give your
    own tests in `notify::` a prefix and `--skip` it.
  - **On macOS** a plain binary posts nothing and warns once; reason the
    rest from `src/notify/macos.rs`.

**On macOS** (`src/clipboard/macos/`):

- `cargo test --lib clipboard::macos` runs the pasteboard's own tests on
  private named pasteboards, which touch nothing of the user's.
- **The general pasteboard**, only if the user agreed (Rules), with
  fixture values only: a copy carries `org.nspasteboard.ConcealedType`,
  `org.nspasteboard.TransientType`, `org.nspasteboard.source` and kpa's
  own marker, written for this Mac only; expiry clears it only while the
  change count is the one kpa's write produced, so a copy made in between
  stays; a lock clears it; a daemon that starts clears kpa's copy and
  leaves another program's, with or without the hiding markers. Read the
  pasteboard's types from a harness of yours (`NSPasteboard`'s `types`),
  never its content, except to check one fixture value.
- **Entry content as data**, on the Mac's own surfaces: the `osascript`
  dialog's message (quotes, backslashes, `& do shell script`, newlines,
  bidi marks), the Touch ID sheet's reason and fallback title, the menu
  bar's menu, and the command name `kpa ssh pending` shows from the audit
  token (an executable whose name holds escapes). Record what kpa hands
  each, with a scripted prompt, an interposed call or the code, and reason
  how it is drawn. If the user agreed to a dialog or a sheet, the hostile
  text rides on another workstream's interactive check where one goes up
  anyway (W2's dialog, W7's sheet): hand it to that workstream.

### W6: Claims and model gaps

W6 covers what falls *between* the other workstreams, not their ground
again. A claim or gap that belongs to a goal another workstream owns is
theirs. Note it in one line under "Handed off", and don't test it or write
a record. A first run that skipped this rule produced eight duplicates with
conflicting triage.

- **Claims versus code.** Grep `README.md`, every doc in `docs/`,
  `config.example.toml`, `nix/hm-module.nix` and source comments for
  `never|always|cannot|guaranteed|zeroiz|only|no code path`. Go through
  the docs' matches one by one, and sample the source comments', which
  run to hundreds. The grep finds fewer mismatches than two other passes:
  run every command and snippet in the README and `docs/`, and diff each
  config key a doc names against `src/config.rs`. Load
  `config.example.toml` and every TOML block in the docs with kpa's
  config, each wrapped to stand alone. Test the assertions no goal
  covers, and the ones that span several goals. When code and doc
  disagree, decide which one is wrong and say so. An accurate doc is a
  valid fix.
- **Built or not.** The docs say at the spot what isn't built yet. Check
  that each such mark is still true, and that nothing else is described
  as built that isn't.
- **Configuration.** Check settings that are accepted but ignored, and
  conflicting or duplicate entries.
- **Dependency posture.** List `unsafe` in the full dependency tree's
  crates that touch untrusted bytes or secrets. Check zeroization coverage
  in `keepass` and `ssh-key`. Use the `cargo audit` and fuzz-build
  results phase 0 produced, and check whether CI runs either. Pinned
  versions that are out of upstream support, or not yet in it, are a
  finding (see ASM-5): take the support status from the crates.io sparse
  index and the crate's `SECURITY.md`, reading a 0.x crate's "current
  major version" as its newest 0.y line, the way Cargo does. First
  compare each version in `Cargo.lock` with the newest one its
  `Cargo.toml` range admits: a patch release the range allows and the
  lock lacks costs only a `cargo update`, and may be the fix.
- **The unit's sandbox** (`nix/hm-module.nix`). No goal rests on it (§5),
  so a weakness there is hardening. Check each directive against what the
  daemon and its prompt children do, in a transient unit on the box's user
  service manager (Rules).
- **Model gaps.** Do one STRIDE pass per trust boundary looking for threats
  that §7 lacks, and for any entry that is wrong, too broad, or rated at
  the wrong severity. Each becomes a *Model gap* finding with the exact
  proposed text for `docs/threat-model.md`.
- **T-18.** An accepted risk with an in-scope list: test each
  item on it, the daemon's memory read by the same uid among them. A
  ptrace check needs the tracer to be the daemon's ancestor, with a
  control child attached too: otherwise `ptrace_scope` alone explains the
  `EPERM`. A Python parent that starts both and calls
  `ptrace(PTRACE_ATTACH)` through `ctypes` is such a tracer; `strace -p`
  run from a child isn't. What it says of a passkey's sign-in and of the
  passkey cache is W9's.

**On macOS**:

- **Claims versus code** for each row of `docs/portability.md`'s table,
  against that seam's macOS file, and for every "on a Mac" in the threat
  model and the other docs.
- **The launch agent** (`nix/hm-module.nix`, `launchd.agents.kpa`): what
  it sets, and what it lacks of the Linux unit's sandbox (no goal rests on
  either). `SSH_AUTH_SOCK`: a second agent (`kpa-ssh-auth-sock`) runs
  `launchctl setenv` at every login, over the system agent's listener,
  and the login shells' wiring replaces only a socket that is launchd's
  own listener or unset. Evaluate the module with `nix eval`: it needs
  the home-manager options it reads, which the `stub` module in
  `nix/hm-module-check.nix` declares (copy it), and the module itself
  from `builtins.getFlake "path:<tree>"`. Never load the agent.
- **Signing.** Release binaries are signed ad hoc with the hardened
  runtime and not notarized (ASM-10): read
  `build_support/codesign-adhoc.sh` and `.github/workflows/release.yml`,
  sign a copy of a plain build with the script in the scratchpad, and
  check with `codesign -d --entitlements - ` that no entitlement loosens
  the runtime.
- **Dependency posture.** The macOS-only dependencies
  (`cargo tree --target aarch64-apple-darwin -e no-dev`): their `unsafe`
  and FFI, as for the rest.

### W7: SSH agent policy

Which signatures the agent makes, for whom, and after which prompt
(`docs/ssh-agent.md` has the design). The socket as a transport is W1's,
key material in memory is W2's, and how a hostile title looks in a prompt
is W5's.

On the box, drive the agent the way `tests/ssh_agent_serve.rs` does, with
the real OpenSSH tools (`ssh-add -l`, `ssh-keygen -Y sign`, `ssh` to an
`sshd` of your own on localhost) and with raw frames where a tool can't
say what you need, such as a session-bind signed by a throwaway host key.
`tests/ssh_forwarding.rs` forwards the agent with the real `ssh -A`
through a private `sshd`. A scripted confirm prompt that records
`KPA_PROMPT_MESSAGE` and `KPA_PROMPT_DATA` and answers `Allow`, `Deny`,
something else or nothing gives every outcome on demand. When a result
through the real `ssh` surprises you, reproduce it with raw frames against
the same agent before you record it: a stale `sshd` gives false leads.
Where a verifier compares with OpenSSH's own agent and no source is
offline, `strings` on `ssh-agent` plus a run of the real agent will do.

- **G-13.** A database that doesn't opt in, and a `serve = false` key:
  neither listed nor signed with. A locked database: listed from the key
  cache, nothing signed. Unlock on demand: the password prompt, then the
  confirm prompt, and no signature if the second is refused. Each
  `confirm` setting. What an approval covers: try another key, another
  destination, bound against unbound, another purpose, and the same
  request after a lock. `ssh_approve` with an unknown id, an expired one,
  one from before a lock, and the one-signature window of a
  `confirm = "always"` key. A login whose session isn't the one its
  connection is bound to. A SHA-1 RSA request.
- **Policy is config's.** Database content that might steer it: per-entry
  agent settings a KeePass client stores, a key present in two databases,
  a key in the recycle bin or in an entry's history.
- **G-14.** Mark a connection forwarded with a first session-bind that
  claims it: one that verifies, and one that doesn't, whether it was
  forged or is an honest one the daemon can't verify. Then try to unmark
  it with later binds. On a forwarded connection: which keys are listed;
  that only a login signs, only for the session its destination bound,
  and never without a destination; that `confirm = "never"` still asks,
  and `"always"` asks each time; that the idle timer doesn't move; and
  that nothing sent on the agent socket approves, locks, or unlocks
  without the password prompt.
- **What a forwarded approval covers** (T-20). After one `Allow`, try the
  same key and destination from a second forwarding session through the
  same host, through another forwarding host, for another destination,
  and from a local connection; and try a local approval against
  forwarded use. Check what `kpa ssh grants` and `kpa ssh pending` say of
  each, and that a lock drops them all.
- **G-15.** Add, remove, remove-all, smartcard, lock, unlock and unknown
  extensions: each fails, and changes nothing.
- **T-23.** Count prompts. Several signers at once for one key raise one
  confirm prompt. A cancelled or timed-out prompt holds the database's
  prompts back, a `Deny` doesn't. Password and confirm prompts never share
  the screen. A confirm prompt that fails, is killed, times out or prints
  anything but `Allow` approves nothing. A passkey's prompts are W9's.
- **T-25.** Read what each prompt says, in its message and in its data,
  and what `kpa ssh pending` lists, for a login, an `SSHSIG` and anything
  else, bound, unbound and forwarded, against what is then signed. Name
  the hosts every way `known_hosts` can: a plain line, a hashed one, a
  revoked one, a wildcard and a negated pattern, the same key in two
  files. For a host that presents a certificate: a CA line that matches a
  principal, one that doesn't, a revoked CA, and a certificate that is
  expired, a user certificate, carries a critical option, or that its CA
  didn't sign. For a forwarding chain: one host, several, and more than
  the message has room for.
- **T-15.** From a process that holds the agent socket and nothing else:
  what it lists, and what it can get signed without the control socket.
- **A requester that leaves** (a password prompt and an approval). Close or
  half-close its connection at each moment: before any byte, mid-frame,
  with frames pipelined, queued behind another prompt, before its
  database's turn, as one of several signers of a key, with the prompt up
  and with the user typing. A password prompt stays up and ends only on its
  database's lock and its timeout, so a typed password still unlocks; a
  confirm prompt and a Touch ID sheet end with their requester, and
  nothing is signed. Then see where the typing goes: on the box, with the
  real prompt program and `sway`, type into a window of your own behind it
  (a terminal that logs its input); on the Mac that is an interactive check
  with a scratch text window, a window of another app, which needs the
  user's agreement in phase 0. Run W9's page that aborts and the agent's
  case together.
- A forwarded login is refused as `no destination` unless a non-forwarding
  bind follows the forwarding one: a forwarded-prompt test needs both.
  `tests/common/mod.rs` replaces `ssh_agent.known_hosts` with its own file:
  a T-25 check changes that line in its copy. A debug build's key
  derivation takes seconds: wait for the state, not a time. Fixtures copied
  over a tree while its tests run make the freshness guard list no key.

**On macOS** (`src/prompt/device_check/`). The policy is shared code, tested
on the box with the real OpenSSH. On the Mac the Rules forbid the OpenSSH
tools: drive the agent socket with raw frames only, enough to compare the
shared cases, starting from `mod raw` in `tests/ssh_agent_serve.rs`.

- **G-13.5, the device check.** With `device_check = true` and a reader, an
  approval is the Touch ID sheet: a fingerprint approves; a failed or
  dismissed sheet, its fallback button, the prompt's timeout, a lock and
  a requester that leaves approve nothing. Run a lockout too, both during
  a sheet and while Touch ID stays locked out, and say what approves
  then. With no reader, or
  `device_check` unset or `false`, the `confirm_prompt` decides, and with
  none `kpa serve` doesn't start. With `device_check = true`, no reader and
  no program, a signature that needs one is refused: the in-process harness
  shows that with `Backends` whose check is unavailable. A harness with the
  check on builds the daemon itself: `kpa::daemon::build` with `Backends::real`, a
  `DisplayWriter` set to unlocked, `authn::assume_origin` for each
  socket, `serve_agent` and `serve_control`. Run each outcome's routing
  with the check unavailable and a scripted program, and leave the sheet
  to interactive checks: one script can run several outcomes (approve,
  requester leaves, lockout) in turn. Otherwise reason from `macos.rs`
  and `approve.rs`.

### W8: Browser surface

What the browser socket answers and for whom, the host's relay, matching,
and what the extension does in a page (`docs/browser.md` describes them).
The socket as a transport is W1's and the `.kdbx` behind it W3's. The
rest of what the browser front end, the host and the extension do is
tested here, the log lines and the prompt included.

The Rules say what a host, `kpa browser register` and a browser must never
touch. Browsers run on the box. The flake's checks run them headless in a
sandbox or a VM (`extension-find`, `browser-e2e`, `hm-module-browsers`;
the box can't run `browser-e2e`'s VM), and `extension/test/find/` and
`extension/test/e2e/` hold the drivers that start each browser with a
profile of its own, to copy from. Outside the flake's VM, Chromium's
driver needs a `version` in the extension's manifest (the tree's has
none until it is packed) and
`--disable-features=DisableLoadExtensionCommandLineSwitch`, without which
Chromium ignores `--load-extension`; its Firefox opt-in check can't run on
the box's Firefox outside the flake's own check, so run that or expect the
failure. `node run.js` with `KPA_TEST_CHROMIUM`, `KPA_TEST_FIREFOX`,
`KPA_TREE_CHROMIUM` and `KPA_TREE_FIREFOX` set runs `extension-find` outside
the sandbox, in under a minute cut to one page: the cheapest way to try a
hostile page in both browsers. They load a
tree changed for the test, with the optional hosts granted and a driver
page that a web page can reach: check what a page can see of the extension
on the trees as they ship
(`nix build --no-link --print-out-paths .#extension-chromium .#extension-firefox`).
Where no browser can run, what the extension does in a page is reasoned:
say so.

Drive the socket the way `tests/browser.rs` does, in-process, with raw
request lines, and the host the way `tests/browser_host.rs` does, with
frames on its stdin and a runtime directory of its own.

- **G-3.7, `fill`.** Ask for each field alone and together; `fields` empty,
  duplicated, with an unknown name, and with `Notes`, `otp`, a seed field's
  name or an attachment's; an entry that lacks a field asked for. Only the
  fields asked for may come back, and a failed fill answers none of them.
  The entry for another uuid, another database, another origin, the
  recycle bin, a group or entry marked `BrowserHideEntry` (as text and as
  the bytes a base64 reader makes of it), a database with
  `serve_logins = false`, and a locked or changed one: each is refused with
  the code `docs/browser.md` § 7.4 names, and none says more than that.
  `logins` against the same databases: nothing protected in a title or
  username, `has` only for what exists.
- **`search` and `from_search`** (G-3.7, T-27). A query of no word, of
  256 bytes and of one over; a query that finds an entry only by what is
  protected; the cap of 20 and the order it keeps; a locked, a changed and
  an opted-out database; the `host` of a protected URL that matches the
  page and of one that doesn't. A fill marked `from_search` may skip the
  URL rule and nothing else: try it with the recycle bin, the hide mark on
  an entry and on a group, nothing to fill, an unknown uuid, an opted-out
  and a locked database, an empty `fields`, and a field the entry lacks.
- **The gate, G-12.6 and G-5.** Each requester and display-session
  combination (`authn::Origin`, a `DisplayWriter`) for `logins`,
  `fill` and `unlock`: `no_display` before anything is listed, and
  unknown, opted-out and in-progress databases answered before the gate for
  `unlock` alone. A screen that locks between an unlock's token and its
  gate, a lock while its prompt is up, a prompt nobody answers. Count the
  prompts. Read the message and the data with hostile hosts: IPv6 in
  brackets, a name at 253 bytes and one over, punycode, control and bidi
  characters in anything a request carries. Idle timer: a `fill` resets
  it, a `logins` and a `search` don't.
- **Matching** (T-27, G-16.4). Build entries with the URL in `URL` and in
  `KP2A_URL*` fields, protected ones included, and drive § 4.3's table and
  everything off it: look-alike hosts (`notexample.com`,
  `example.com.evil.test`, `evilexample.com`), a parent and a child
  domain, a trailing dot, upper case, IDN, IP addresses against names, an
  `http` page against an `https` entry and the reverse, ports (named, the
  scheme's default, another), a value with no scheme, `ssh://` and
  `androidapp://`, patterns with `*`, a value that isn't a URL, userinfo
  and paths in an origin, and a public suffix as an entry's URL. The order
  of the listing must not depend on a protected title. Then check `fill`
  re-checks, with the same function, for an entry that stopped matching
  between `logins` and `fill`.
- **The log** (G-4.1). Run every op at `debug`, failures included: a
  fill's line names fields, title (the uuid for a protected one) and
  database, never the site, a value or a code. A passkey sign-in's line is
  W9's.
- **The host** (T-28, G-11). `src/bin/kpa-browser-host.rs` and
  `frontends/browser/host.rs`: frames at the cap and one byte over, of
  length 0, and of a length of 4 GiB with the stream cut short; frames cut
  at each byte; stdin closed mid-frame; no socket; a daemon that closes
  without answering or never answers; an answer of exactly 1 MiB and one
  byte over. It must ignore its arguments, write an answer to its stdout
  and nowhere else (G-3.7), and keep no copy of one in any buffer: scan
  its heap as W2's heap-residue scan does, on the box (on a Mac another
  process's memory takes root). Run the `browser_host_frames`
  fuzz target for a bounded time, with `-detect_leaks=0` or after rerunning a
  leak's input (`browser_request` is W1's).
- **`kpa browser register`** (G-1, T-3). Against scratch `HOME` and
  `XDG_CONFIG_HOME`, including empty and relative ones: only the browsers
  that have a configuration directory get a manifest, in their own
  directory and nowhere else; a manifest that is a link, a directory, a
  link at the temporary name, a read-only directory; a relative `PATH`
  entry; a host that is a link. The manifest allows exactly one extension,
  and the ids are the extension manifests' (`nix/package.nix` derives the
  same two).
- **The extension** (G-16.1 to G-16.4, T-26, T-28). The passkey page script,
  relay and background code are W9's. Read `extension/manifest*.json`,
  what `nix/extension.nix` packs and what
  `.github/workflows/release.yml` ships: the permissions are
  `activeTab`, `nativeMessaging`, `scripting` and `storage`, with no host
  permission granted, optional host permissions that are exactly
  `http://*/*` and `https://*/*`, no declared content script,
  web-accessible resource or `externally_connectable`, a settings page, and
  nothing else in the tree. Messages to `background.js` from a page of a
  web site, another extension, a tab and the extension's own other pages:
  only the popup may ask. What each `executeScript` injects and where:
  `documentIds` on both injections of a fill, and the origin check where
  the browser names no document. Run `fill.js` against hostile pages with
  the real browsers in a throwaway profile or the flake checks: a field
  that moves, hides or is replaced after it was found, a `maxlength`
  changed, a frame that navigates to another origin between the listing
  and the fill, a page that redefines `Event`, `FocusEvent`, `Node` and a
  field's `value` setter in its own world, fields in closed shadow roots,
  a form that submits itself on `change`, and a page that listens for every
  event to read the values. Nothing of the extension may be visible to a
  page before the popup is opened, with neither the badge nor passkeys on,
  and no value may reach a document of another origin than the listing's.
  A field hidden from the start counts too: opacity or a clip on an
  ancestor, a wrapper round a `<slot>`, an opaque cover over part of a
  same-origin frame, a detached element, `maxLength`. Public login pages
  may be loaded from the box with nothing typed.
  Messages from a page of a web site, another extension, a tab and the
  extension's own other pages are dropped with passkeys on as well, except a
  relay's connection, which W9 tests.
- **The badge** (G-16.2, T-26, T-28). With the optional hosts granted (the
  flake checks' test tree grants them; a throwaway profile can too), the
  content script `watch.js` runs in every page: it must change nothing in
  the page (record the page's own DOM mutations and events) and send the
  background only `refresh-badge`. The background must ignore that message
  from a sub-frame, another extension, a page of the extension and a tab
  that doesn't show an `http` or `https` page, and while the permissions
  aren't held, and must ask kpa only when the page has a login form, about
  the origin the browser reports. A page that adds and removes a login form
  must not make it ask more than about twice a second, and must never
  see the count. Revoking the permissions must unregister the script, stop
  the copies in open pages and clear every badge. The passkey scripts'
  registration is W9's.
- **The popup's text** (G-10, T-13). Titles, usernames, a search result's
  `host`, a database's name and an error's `detail` that hold markup: each
  is shown as text, in the list, in the status line and in a `title` or
  accessible name.
- **What the extension keeps and sends** (G-4.6, T-2). After each kind of
  pick, read every storage area the browser gives an extension: the
  session's holds a database's name, a uuid and a time, for five minutes
  at most, the local one holds the `badge` and `passkeys` booleans and
  nothing else, and the others nothing. No part of the extension asks anything
  of the network or loads anything from outside its package: read its
  scripts, pages and styles for it, and record a run's traffic (Chromium's
  `--log-net-log`).
- **The release's packages.** No goal covers how the extension is built
  and signed: these are `docs/browser.md` § 9.2's claims, so a finding here
  is hardening or a model gap. The workflow's permissions and where its
  secrets go, that each package carries only the tree's files, under the
  manifest the tree gives it (G-16.2 rests on that), and that the version
  checks fail closed.

**On macOS** (`src/frontends/browser/register/macos.rs`,
`src/frontends/browser/input_wait/macos.rs`). The extension is the same
tree on both, and browsers run on the box.

- `kpa browser register` against a scratch `HOME`: only the browsers whose
  directory exists under `Library/Application Support` get a manifest, in
  their `NativeMessagingHosts`, with the cases of the list above.
- The host waits for input with kqueue: the frame cases above (cut
  frames, stdin closed mid-frame, a daemon that never answers) on both. It
  finds the browser socket under `$HOME`.
- The gate in-process, as W4's routing: the requester behind the host is
  in the browser's audit session.

### W9: Passkey sign-in

What `passkey_sign_in` checks, signs and asks, the cache of hashes,
`kpa passkeys`, and the extension's passkey scripts (`docs/passkeys.md` is
the design; `docs/browser.md` § 6.5, § 7.5, § 7.6 and § 8 are the
reference). The socket as a transport is W1's, a passkey's key in memory
W2's (T-22), a hostile database's framing W3's and W5's, and the popup, the
badge and a fill W8's.

Start `kpa serve` under `env -i` as the Rules ask (`XDG_RUNTIME_DIR` in
`<run>`, `XDG_CACHE_HOME` and `HOME` in your work directory, both private
buses), with a config whose databases are copies of the fixtures' passkey
database under other names and `serve_passkeys = true` where the test needs it.
A scripted `passkeys.confirm_prompt` and `password_prompt` give every
outcome on demand: each writes what it was asked (its stdin,
`KPA_PROMPT_MESSAGE`, `KPA_PROMPT_DATA`) and its process id to files, waits
while a marker file exists, and prints a line from a queue file, a line kpa
didn't offer, nothing, or exits with a failure. `tests/common/passkeys.rs`
has both, and `Answer::verifies`, which checks a signature against the
passkey's public key; `assert_signed` in `tests/browser.rs` checks the rest
of an assertion as a site would. A harness copies these. The sites are
made-up names and the passkeys the fixtures' throwaway ones. Drive the
socket with raw request lines as `tests/browser.rs` does, in-process, with
`authn::Origin::outside()` to place the requester outside the desktop, and
the host as `tests/browser_host.rs` does. Where a browser is needed, use the
flake's `extension-find` check or a profile of your own on the box, as W8
does, never one on the Mac: say so where none could run. Quick unlock covers
a sign-in too: the fake enclave with `fixture_with_quick` drives it, and the
repo has no such test for it.

- **The origin and the site** (G-17.2, T-29). Drive § 7.5 step 2 with an
  origin of each kind: `https`, `http` on `localhost`, on a name under it and
  on another name, an IP host, a host in upper case or with a trailing dot, an
  IDN host in Unicode and as punycode, a port, userinfo and a path, and one
  that isn't `http` or `https`; and a `site` that is the host, a parent domain,
  a look-alike (`evilgithub.com`), a public suffix (with an entry planted for
  it), not in the form a host is read in, over 253 bytes, or empty; and a frame
  whose origin differs from the tab's in scheme, host or port. Anything kpa
  doesn't serve is `site_mismatch`, with no prompt, nothing signed and
  nothing in the log above `debug`, or `malformed_request`, likewise but
  for one `warn` line that names the error and nothing of the request.
  Then what a served
  request signs: for each algorithm, the assertion verified against the
  public key, the client data byte for byte
  (`{"type":"webauthn.get","challenge":…,"origin":…,"crossOrigin":false}`),
  the hash of the site's id, user present and user verified set, the entry's
  backup flags, a counter of 0, the signature's form; a challenge or an
  allow list that isn't base64url read strictly (padding, another alphabet,
  spare bits, white space), a list that fills the 64 KiB line, and a
  credential id on the list that is no candidate.
- **The approval and its bypasses** (G-17.3, T-23, T-25, T-29). Each
  `confirm` value, and what each keeps: `"once"` per passkey and not per
  site, across a lock and an unlock, after an account was picked, after an
  unlock on demand (the passkey asks), and `"never"` right after the password
  is typed. A choice that asks whatever `confirm` says: two accounts, a locked
  database on offer beside a site that never asks, an allow list that leaves
  one. An approval for one passkey covering another, of the same site, in
  another database, or for another origin or frame; one from before a lock;
  one that comes as its database locks and is unlocked again; a lock between
  the decision and the signature. The same credential in two databases, the
  first locked. An override for a parent domain and a request from a page
  under it (accepted: NG-10). A prompt program that prints a line kpa didn't
  offer, a case or white-space variant of `Allow`, exits with a failure, is
  killed, times out or prints nothing; accounts named `Deny`, `Allow` and
  `Use another authenticator`, twins, and more than 20 of them. Database content
  that might steer the policy (attributes or custom data named like a
  setting). A sign-in that asked nothing is no activity, one the user
  approved is, and a refusal isn't (G-5.2).
- **A page that waits** (G-17.5, G-16.6). A request with `waiting` under
  each setting: no `autofill` anywhere, a site's `autofill = true` and
  `false`, a database's `autofill_passkeys` with and without an override,
  and two databases of which one counts (an account in the other is no
  choice: `"never"` signs where a button would ask which). It never gets
  `Use another authenticator`, a deny is `refused`, a dismissed lone password
  prompt is `another_authenticator`, and a locked database that counts is
  offered. The config errors: `autofill_passkeys` or an override under a
  database without `serve_passkeys`, a `relying_party` given twice or not in
  lower case. In a browser, from the extension's world and not the page's: the
  relay holds a waiting request until its document is visible and has the
  focus, and a page that overrides `document.hasFocus`, `visibilityState` or
  fires events can't release it; one waiting request is answered for each
  document, and one that ended before an answer leaves the turn (Firefox
  aborts the first of two conditional requests); a button request takes a
  waiting one's place and ends its prompt; the page is told nothing of kpa's
  answer but an assertion. These bind a request that says it waits and not a
  page's own script, which can ask the button's way from a hidden tab
  (T-23, NG-10): that is accepted, not a finding.
- **Unlock on demand** (G-12.7, G-17.1, G-5.10). One locked database alone,
  beside unlocked candidates, and several; a cache that lists a passkey the
  database has lost (the typed password unlocks, nothing is signed, the answer
  is `refused`) and one that lacks one; a database whose unlock someone else
  has started, or finished meanwhile; a screen lock between the unlock's token
  and its gate; a request from outside the desktop, or while the screen is
  locked, answered before any database or cache file is read (trace the
  in-process harness, or the daemon under `unshare -Ur`: kpa is non-dumpable,
  so `strace` on it otherwise prints pointers, not paths, as W2's persistence
  step says). A dismissed prompt that was the first and only
  question is `another_authenticator`, and a timeout, a lock, a wrong
  password, no output or a prompt that can't run is `refused`, as is a
  dismissal of an unlock picked from a choice. A requester that leaves while a
  prompt is up (a page that aborts, a closed connection, a tab that closes):
  a password prompt stays up and ends only on its database's lock and its
  timeout, so a password typed after still unlocks and signs nothing for
  the page; a confirm prompt and its Touch ID sheet end with the request
  and nothing is signed; a sign-in that asks nothing watches nobody. Run it
  with W7's agent cases, as one rig, and see where the typing goes after
  (W7's method).
- **The cache of hashes** (G-4.2, T-5, T-18). After each unlock read
  `$XDG_CACHE_HOME/kpa/passkeys/`: mode 0600, a line for each passkey kpa can
  sign with and none for one it skips, two 64-digit hex digests and nothing
  else (no site, account, title, uuid, count, time or database name), replaced
  whole, an empty file for a database that holds none. Edit it: added,
  removed, malformed and duplicate lines, a file over 4 MiB, a symlink or a
  directory at its path, a missing or read-only cache directory (the unlock
  still works, with a `warn`), a file left by a database that no longer serves
  passkeys (never read). A FIFO at the cache path shows without `strace` that
  a refused request opens no cache.
- **What leaves, and what is shown** (G-3.8, G-4.1, G-10, T-4, T-13, T-25).
  The credential id and user handle leave only in a `passkey_sign_in` answer,
  for the passkey signed with, and the private key nowhere: run `list`,
  `copy` of the key's attribute, `passkeys` (also `--json`, `--full` and
  `--toml`), a sign-in and a refusal, at `debug`, against a database whose
  values are recognizable strings, and search every response, the log, the
  prompt data and every error for them. The sign-in lines name the site and
  the databases and never the account, the title or the credential id, and a
  request handed back is logged at `debug` without the site. A site or an
  account with escapes, bidi marks, quotes, backslashes, newlines and
  terminal sequences, an account name of 40 bytes and one over, a database
  name of 24 and one over, a site of 253 bytes, a passkey whose site id or
  account is protected (`(protected)`, the uuid): in the message, the data,
  `kpa passkeys` and a `--toml` block, which must paste as TOML. The `reveal`
  calls outside tests are the allow list `docs/threat-model.md` G-3 names.
- **The extension's passkey scripts and background** (G-16.2, G-16.5 to
  G-16.7, T-26, T-28). Read `extension/passkey-*.js`, `options.js` and the
  manifests: the scripts are registered for `https` pages and `http` pages of
  `localhost` names, in every frame, at `document_start`, the page script in
  the page's world and the relay in the extension's, only while the
  `passkeys` setting is on and the optional hosts are held, and unregistered,
  with the relays told to stop, when either goes (both orders, and the access
  taken back in the browser's settings). The background takes a connection
  only from this extension's relay, named `passkey`, in a frame of a tab that
  shows an `http` or `https` page, and drops anything else: a page, another
  extension, the extension's own other pages, a tab of another kind, a
  message while passkeys are off. The origin comes from the sender's URL and
  the tab's; a frame of another origin is `site_mismatch` without kpa being
  asked; one request of a tab at kpa at a time, 500 ms apart (`busy`); the
  relay's close closes the native connection. From a hostile page, in the
  flake's browsers or a profile of your own: redefine `Event`, `CustomEvent`,
  `JSON`, `Promise`, `ArrayBuffer`, `AbortSignal`, `addEventListener`,
  `Object.prototype` and `Array.prototype` setters, `navigator.credentials` and
  `PublicKeyCredential`; read and send the events between the page script and
  the relay (they carry no origin and no account name, and a forged one makes
  no signature for another origin or site); a sandboxed frame (an opaque
  origin), frames of another origin above and below, a permissions policy that
  turns `publickey-credentials-get` off (Chromium), a page that isn't a secure
  context, a navigation into the back-forward cache and a closed tab (each ends
  the prompt); options in odd shapes (a challenge or id that isn't a buffer, a
  timeout that isn't a number, an allow list over the 48 KiB bound, an
  extension kpa can't answer such as `prf`), which go to the browser; and the
  credential the page is given. That a page can tell the extension is
  installed is accepted. The shipped manifests keep `activeTab`,
  `nativeMessaging`, `scripting` and `storage`, no host permission, optional
  hosts of exactly `http://*/*` and `https://*/*`, and no declared content
  script.
- **`kpa passkeys` and the config** (G-3.8, T-13). It is no activity and
  doesn't keep a database unlocked; a locked database named in `--database` is
  `locked`; a protected title or site is left out; `--toml` blocks are valid
  TOML whatever the site holds. Diff every key `docs/browser.md` § 8 and
  `config.example.toml` name for passkeys against `src/config.rs`, and try an
  unknown key in `[passkeys]` and `[[database.passkey]]`, a missing
  `confirm_prompt` with a database that serves passkeys, and an override that
  matches nothing (a `warn`, not an error).
- **Fuzzing.** Run `passkey_entry` (a passkey's attributes and key) for a
  bounded time; `browser_request`, which decodes the request, is W1's. A
  passkey's key is file input: one too large, truncated, of another
  algorithm or in a PEM that breaks the armour must be skipped, never crash
  or hang an unlock.

**On macOS.** The sign-in is shared code, tested on the box. The Mac's part
is its seams:

- The cache of hashes under a scratch home's
  `Library/Caches/kpa/passkeys/`: its mode, its content and the edit
  cases.
- The approval as a Touch ID sheet where the check can be made, whose
  `Use another authenticator` button hands the request to the browser:
  the device-check cases of W7, reasoned, and with a real sheet as an
  interactive check if the user agreed to sheets.

## Phase 2: verify

The orchestrator launches the verifiers: a subagent can't launch its own.
The judging (merging duplicates, writing the findings to verify, applying
the verdicts, and phase 3) is the orchestrator's, unless it changed this
skill, the threat model or the audited code in the same session. Then a
fresh `general-purpose` subagent on Opus judges, from this file's Phase 2 and
Phase 3 and the paths: it writes the `<id>.finding.md` files and stops,
the orchestrator launches a verifier for each, and once every verdict file
exists the same subagent, resumed, does the rest. The orchestrator relays
paths and nothing else.

First merge duplicates across workstreams (phase 3's rule) so that each
root cause is verified once, and say in each finding file which other
records share its root cause (another workstream's, the other OS's seam,
a carried-over one), with their paths: the verifier then judges the whole
blast radius without reaching into code it wasn't sent to. Then, for every finding in the
**Vulnerability** or **Model gap** bucket at Medium or above, launch a
fresh `general-purpose` subagent with `model: "opus"`, all in one message:

> Try to refute one security-audit finding on the kpa repo at <repo>.
> Read `docs/threat-model.md` in full, then the Hosts and Rules sections of
> `.claude/skills/security-audit/SKILL.md`. The finding is in
> `<scratch>/audit/verify/<id>.finding.md`, and its `OS` field says where
> it holds. Reproduce it independently on that OS, under
> `<scratch>/audit/verify/<id>/`: on the Linux box through the `box`
> function in Hosts, with `<id>` as its id, with the tree at
> `~/scratch/audit/tree`; on the Mac under its Rules, with
> `<scratch>/audit/RUN-NOTES.md` for both hosts' paths. The user said, of
> the Mac: <their answers, in their words>. Or show why it fails, or show
> that it reduces to an assumption violation, a non-goal, or an existing
> entry. For a finding in shared code, try the other OS too.
> Build crates of your own there, each with the repo's `Cargo.lock`;
> `tests/common/mod.rs` shows how to run the daemon in-process. A step
> that needs the user at the Mac (a Touch ID sheet, a dialog, a screen
> lock) isn't yours to run: prepare it as an interactive check (that
> section of the skill), keep `Evidence:` at what you saw yourself, and
> name the step left under Corrections. Where the
> file merges several workstream records, check each claim, and say under
> Corrections which ones to split off.
> Write `<scratch>/audit/verify/<id>.verdict.md` in exactly this shape:
> a `Verdict:` line (Confirmed | Confirmed with changes | Refuted), an
> `Evidence:` line (Verified | Reasoned), an `OS:` line (Linux | macOS |
> both: where you saw it hold; when a finding has two halves, say under
> Corrections which OS each half was seen on), a `Bucket:` line and a
> `Severity:` line (what you would assign), then `## Corrections` (each
> claim in the record that is wrong, and the correct text) and
> `## Reproduction` (the commands and trimmed output, at most 40 lines),
> and `## Skill notes` (where the skill or the model left you guessing).
> Usage can run out mid-task: write the verdict file as soon as you have a
> verdict, and refine it after. Reply with the five header lines only.

Apply the verdicts: drop refuted findings to Appendix B with the reason,
fold corrections into the record, and take the verifier's bucket and
severity unless you can say in one sentence why the original triage was
right, or the verdict departs from §9 (Hardening is Informational,
whatever the verifier rated it). Take its `OS` too, and for a finding with
two halves each half's own. Raise "reasoned" to
"verified" only when the verifier reproduced it, on the OS it did.

## Interactive checks on the Mac (orchestrator, with the user)

A real Touch ID sheet, `osascript` dialog or screen lock needs the user
at the Mac, and only the orchestrator can talk to them. It runs these
after the verifiers, whenever the user says they are at the Mac, and
phase 3 can be drafted before them.

- **A workstream or verifier prepares each check** that settles a clause
  its other evidence can't, as a script in `interactive/` under its work
  directory (`<scratch>/audit/w<n>/` or `<scratch>/audit/verify/<id>/`).
  The script does everything but the user's part, under the Rules: a
  scratch `HOME`, scripted prompts where the check isn't about them, the
  `device_check = true` only where the check is what it tests. It raises the one sheet or dialog
  (for a lock, it readies the state, and a second script checks it after
  the unlock), records what to record to a file next to it, prints what
  the user is to do, and kills every process it started. Dry-run it with
  a scripted prompt in place of the sheet or dialog, to show the rest
  works. One
  script may run several outcomes in turn (a fingerprint, a requester
  that leaves, a lockout). List it under "Handed off" as
  `Interactive: <path> — on screen: … — user does: … — settles: G-n.m —
  expected: …`, and give the clause the status the other evidence
  supports meanwhile.
- **The orchestrator picks** the checks that settle the most clauses,
  within the "few" the user agreed to, and says in the report which
  clauses stay reasoned. Before running a script on the user's Mac, it
  reads the script and whatever binary it starts.
- **Before each check**, tell the user in a numbered list what will
  appear, what to do, and what to look at and report back (a sheet's
  buttons, a dialog's text, whether it closed by itself). Then stop and
  wait for them to say go: never announce and run in one message.
- **Order.** A lockout leaves Touch ID off until the user types their
  password, so the checks that lock it out come last, just before the
  screen lock, whose unlock with the password turns it back on, and say so
  in their steps. One sheet closes after about three failed touches and the
  lockout comes after about five, so a lockout takes two sheets. A check
  that finds Touch ID locked out already raises no sheet: run it without
  the user, for the part that doesn't need one.
- **The report.** Mark each spot a pending check settles with
  `<!-- PENDING IA-n -->`, and update the spot and drop the mark once the
  check has run. Appendix A gets the checks' results; none of their
  marks is left when the report is done.

## Phase 3: consolidate and report

Merge the workstream files. Deduplicate findings that share a root cause:
keep one finding, list every goal it breaks, keep the strongest evidence,
and list the source IDs in one line at the top of Appendix A
(`W1-1→F-03, W1-2→F-02, …`). Re-check each bucket and severity against §9
yourself rather than trusting the workstream. When workstreams triaged the
same root cause differently, decide and say why in the record. Order by
severity, then bucket. A defect in shared code seen on both OSes is one
finding, with OS `both`; one goal broken by each OS's seam is a finding per
seam, since each has its own fix. Number the findings `F-01`, `F-02` and so on,
keeping every workstream ID as it is wherever a record or Appendix A
cites a source: a blanket substitution turns `W2-02, W2-03` into
`F-15, F-15`. Write
`docs/audits/<YYYY-MM-DD>.md`, adding `-2`, `-3`, … if that file exists.

Appendix A lists clean results only. Something odd that breaks no goal
still gets a record, as Hardening. Where several records share a rig,
describe it once under "Harness rigs" at the head of Appendix A and point
to it from each.

### Report structure

The layout follows the OWASP Web Security Testing Guide's reporting
chapter (v4.2 §5: Introduction, Executive Summary, Findings, Appendices).
Its per-finding *Likelihood / Impact / Risk* fields map onto the threat
model: likelihood is the actor's reach (`ACT-n`), impact is the asset and
goal (`A-n`, `G-n`), and risk is the §9 severity. Keep the headings and
field names exactly as below so the report parses mechanically.

```markdown
---
date: <YYYY-MM-DD>
commit: <short sha>
threat_model: <content hash of docs/threat-model.md from phase 0>
hosts: { linux: "<distribution and version, arch>", macos: "<version, arch>" }
findings: { critical: N, high: N, medium: N, low: N, informational: N }
---

# Security audit — <YYYY-MM-DD>

## 1. Introduction

Scope (commit, the two hosts, what was and wasn't exercised on each),
method (the workstreams; which checks ran on which OS; verified versus
reasoned), and limitations per OS (what couldn't be tested and why: no
KVM on the box, what the user didn't agree to on the Mac, a seam that
can't be driven without root, and so on).

## 2. Executive summary

Three to six sentences: the overall verdict, the worst finding, and the
memory-safety verdict.

| Goal | Linux | macOS | Findings |
| ---- | ----- | ----- | -------- |
| G-1 Read-only | holds · verified | holds · reasoned | F-nn, … |
| G-5.1 Lock triggers | …one row per goal; split a goal into one row per numbered clause when its clauses differ in status on either OS… |

A status is holds, broken, partial, not implemented, not checked or n/a
(a clause that OS doesn't make), followed by verified or reasoned.

## 3. Findings summary

| ID | Title | OS | Bucket | Severity | Goal | Fix lives | Status |
| -- | ----- | -- | ------ | -------- | ---- | --------- | ------ |

## 4. Findings

<one finding record per finding, in table order>

## 5. Proposed threat-model changes

Exact replacement or insertion text for each model-gap finding, keyed by
finding ID, ready to apply.

## Appendix A. Checked and clean

Per workstream and OS: what was tested and came back clean, with the
command or harness name. This is what stops the next audit redoing the
work.

## Appendix B. Out of scope and refuted

One line each: the claim, its bucket (assumption violation, out of scope,
or refuted), and the ASM-, NG- or verifier reason.
```

### Finding record

Each finding is self-contained, so a remediation agent can be handed one
record plus the threat model and nothing else. Two consequences:

- **The reproduction runs from the record alone.** The scratchpad is gone
  by the time anyone reads the report, so inline the commands, config and
  harness source. Never refer to a script by its file name only
  (`drive.py idle`). Cut harness code down to the lines that matter.
- **Keep it short: about 60 lines per record, 20 for Informational.**
  Trim output to the lines that show the defect. Exhaustive data, such as
  fuzzing tables and race counts, goes in Appendix A, with one line in the
  record pointing to it. An Informational record keeps the field table,
  Description and Remediation. It needs Reproduction only if the defect
  isn't obvious from the code, and it drops Impact, since Informational
  means no goal breaks.

```markdown
### F-nn · <title: the defect, not the fix>

| Field | Value |
| ----- | ----- |
| Bucket | Vulnerability / Model gap / Hardening |
| Severity | Critical / High / Medium / Low / Informational |
| OS | Linux / macOS / both |
| Threat model | G-n · ACT-n · TB-n · T-n (· A-n) |
| Location | `path:line` (one per line if several) |
| Evidence | Verified / Reasoned |
| Fix lives | this repo / upstream (`crate`) / doc / split — see Remediation |
| Status | Open |

**Description.** What is wrong and why it breaks the cited goal.

**Reproduction.** Exact steps or harness source, on the OS the record
names, and the real output pasted. For reasoned findings, the code path,
step by step.

**Impact.** Who gains what, in threat-model terms: actor, asset, and the
conditions it needs.

**Remediation.** The change, with enough precision to implement directly.
When the fix is split across this repo, upstream and the doc, say which
part is fixable here and don't imply that part solves the whole problem.
If the fix costs something (a second parser to maintain, a dependency),
price it.

**Acceptance criteria.**
- [ ] A test, preferably in-process and needing no fixture file, that fails
      before the fix and passes after. Heap-residue scans are too dependent
      on the allocator to be tests, so name the audit check to re-run
      instead.
- [ ] Any doc or threat-model text that has to change with it.
```

Severity follows threat model §9. Hardening, assumption violations and
out-of-scope items are **Informational**. A model gap takes the severity it
would have once the proposed entry is adopted, and is Informational when
that entry only records what kpa already accepts. In the summary table's
Goal column, the first goal is the one the finding is triaged under.

`Status` is for remediation. Fixers change it to `Fixed in <sha>` or
`Won't fix: <reason>`, and cite findings in commits as
`docs/audits/<date>.md F-nn`.

## Finishing

- Confirm `git status --porcelain` is unchanged, and sweep both hosts as
  the Rules say. Check the report has no `PENDING` mark left and no raw
  control, format or private-use character (Rules).
- Stop the box (`aws ec2 stop-instances`, with the agent's credentials as
  Hosts says; its id is the `HostName` in `<linux-host>/.agent/ssh_config`)
  once nothing left needs it (the interactive checks run on the Mac
  alone), unless the user wants it running. Destroying it is the user's,
  with their own credentials (`umask 077; tofu destroy`).
- If the user lifted a permission rule for the run (phase 0), remind them
  to restore it.
- Lead your reply with the executive summary's verdict and the findings
  summary table, then the path of the report. End it with the skill notes
  the workstreams and verifiers left, and your own.
- Don't commit unless asked. Don't apply the threat-model changes from §5
  unless asked: they're proposals.
