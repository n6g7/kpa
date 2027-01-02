# <img src="assets/icon/colour/locked.svg" width="64" align="absmiddle" alt=""> kpa

> This is untested, incomplete software. I can't guarantee that this won't leak
> passwords anywhere, or that it will work at all. Don't use it with sensitive
> password databases. Or, better yet, don't use it at all.

> Full disclosure: this is almost completely designed and implemented by AI.
> I'm doing my best to review its work and make sure it is secure and bug free,
> but I cannot guarantee that this isn't fundamentally flawed. Be warned.

A small, read-only KeePass agent: holds `.kdbx` files (KDBX3 and KDBX4 only)
unlocked in memory and serves free-text search plus secret-copy-to-clipboard
to a launcher and a CLI over a Unix socket. Read-only by design — no code
path can write to a database — so it's meant to be safe to run alongside a
client that already has write access to the same files.

See [`docs/design.md`](./docs/design.md) for the design,
[`docs/module-structure.md`](./docs/module-structure.md) for how the code is
divided, [`ROADMAP.md`](./ROADMAP.md) for where kpa is going, and
[`TODO.md`](./TODO.md) for the work under way.

## Platform

kpa runs on Linux, and on macOS 15 or later on Apple silicon.

On Linux, locking on screen-lock and suspend needs systemd-logind reachable
on the session/system bus. Without it, kpa still runs and the per-database
idle timer still locks databases — screen-lock and suspend just never
trigger a lock, silently.

On a Mac, `kpa serve` is a launch agent in your login session: it locks with
the screen, when you switch to another user and before the Mac sleeps, and an
SSH signature or a passkey sign-in is approved by its prompt program, or with
Touch ID where the Mac has it if you set `device_check = true`. A database
that sets `quick_unlock_ttl` unlocks with Touch ID, for that long after you
last typed its password. Safari and the password fields of native apps aren't served, and
an SSH session to the Mac has no desktop, so kpa asks there on the terminal
([`docs/design.md`](./docs/design.md) § Where kpa runs).

## Install

Each release also carries `kpa-<version>-<target>.tar.gz` with `kpa` and
`kpa-browser-host`, for Linux (`x86_64` and `aarch64`, static musl) and for
macOS on Apple silicon (`aarch64-apple-darwin`; Intel Macs aren't
supported). On macOS, `kpa` is a link to the program inside the app bundle
`kpa.app`, which the archive carries beside it: keep `kpa` and `kpa.app` together. The
bundle and `kpa-browser-host` are signed ad hoc and not notarized, so a
browser-downloaded archive is quarantined: clear that before running them.

```sh
tar -xzf kpa-<version>-aarch64-apple-darwin.tar.gz
xattr -dr com.apple.quarantine kpa-<version>-aarch64-apple-darwin
./kpa-<version>-aarch64-apple-darwin/kpa version
```

The flake exposes a package (`nix build`, or `nix profile install
github:n6g7/kpa`) and a home-manager module:

```nix
{
  inputs.kpa.url = "github:n6g7/kpa";

  # In your home-manager configuration:
  imports = [ kpa.homeManagerModules.default ];
  services.kpa = {
    enable = true;
    settings = {
      idle_timeout = "30m";
      password_prompt = [ "sh" "-c" "exec fuzzel --dmenu --password --prompt \"$KPA_PROMPT_MESSAGE\"" ];
      database = [
        { name = "personal"; path = "/home/you/passwords.kdbx"; }
      ];
    };
  };
}
```

`settings` is written to `~/.config/kpa/config.toml` in the shape
documented by [`config.example.toml`](./config.example.toml). The module
runs `kpa serve` as a user systemd service (`systemctl --user status kpa`),
sandboxed by default (`NoNewPrivileges`, a restricted syscall filter,
`AF_UNIX`-only sockets, and more — see `nix/hm-module.nix`). Each setting
is applied with `lib.mkDefault`, so it can be loosened per directive with
`systemd.user.services.kpa.Service.<name> = lib.mkForce ...;`.

On macOS the module runs `kpa serve` as a launch agent instead, started at
login, logging to `~/Library/Logs/kpa.log`. The Nix package's `kpa` is the
app bundle `kpa.app` (`bin/kpa` links to it, and the launch agent runs it from
inside), and its binaries are signed ad hoc with the hardened runtime
(`codesign -d --verbose=2 $(which kpa)` shows `runtime` among the flags).
`services.kpa.promptPath` sets the `PATH` of the launch agent, which is where a
prompt program named without a full path is found.

`services.kpa.sshAgent.enable = true` makes kpa your SSH agent, on Linux and
on macOS: the module points `ssh_config`, login shells and, for apps started
from the Dock or the Finder, the session's environment at kpa's socket
([`docs/ssh-agent.md`](./docs/ssh-agent.md) § 8). A forwarded agent still
wins.

The module also puts `kpa` on your `PATH`. `services.kpa.pick.keyBinding`
binds a key to `kpa pick` in the zsh, bash and fish shells home-manager
manages (null by default, so no key is bound):

```nix
services.kpa.pick.keyBinding = "ctrl-s"; # or "alt-s", and so on
```

The key runs `kpa pick` as a command line, as if you had typed it, and
your half-typed line comes back at the next prompt. For `ctrl-s` and
`ctrl-q` it also turns off the terminal's flow control, which would
otherwise swallow the key.

For the browser extension, `services.kpa.browsers` lists the browsers to
write kpa's native messaging host manifest for (`"firefox"`, `"chromium"`,
`"google-chrome"`, `"brave"` and `"vivaldi"`; none by default, so nothing is
written):

```nix
services.kpa.browsers = [ "firefox" "chromium" ];
```

When a Chromium-based browser is listed, the module also keeps the unpacked
extension at `~/.local/share/kpa/browser-extension` (under `$XDG_DATA_HOME`),
a path that stays the same across upgrades, to load from the browser's
extensions page with its developer mode on. Installing the extension in a
browser profile is a step of your own. The package also carries the manifests,
at `etc/chromium/native-messaging-hosts/` and
`lib/mozilla/native-messaging-hosts/`, where the browser packages that take a
list of native messaging hosts look for them. Without home-manager,
`kpa browser register` writes the manifests for the browsers it finds.

Without Nix, each [release](https://github.com/n6g7/kpa/releases) carries
`kpa` and `kpa-browser-host` for Linux on x86_64 and aarch64 (arm64),
statically linked so they run on any distribution, and for macOS on Apple
silicon, in `kpa-<version>-<target>.tar.gz`, where `<target>` is the Rust
target triple (`x86_64-unknown-linux-musl`, `aarch64-unknown-linux-musl`,
`aarch64-apple-darwin`). Put both on your `PATH` (on a Mac, the directory
that holds `kpa`, `kpa.app` and `kpa-browser-host`), start `kpa serve` with
your session (on a Mac, with a launch agent like the one in
`nix/hm-module.nix`, which runs `kpa.app/Contents/MacOS/kpa` by that path),
and run `kpa browser register` for the browser
extension.

## Build & test

A Nix flake provides the whole toolchain (`cargo`, `rustc`, `clippy`,
`rustfmt`, plus `keepassxc-cli`/`pykeepass` for building throwaway test
fixtures):

```sh
nix develop -c cargo build
nix develop -c cargo test
```

`direnv allow` drops the `nix develop -c` prefix. CI
(`.github/workflows/ci.yml`) runs the same commands on every push and PR, on a
Linux and a macOS runner.

On Linux, three tests in `crates/kpa/tests/clipboard.rs` drive the live Wayland clipboard, which
anything else in your session can interfere with, so `cargo test` skips them.
They need a compositor that exports `WAYLAND_DISPLAY` to the service
manager, and a logind display session. Run them when you change the
clipboard logic:

```sh
nix develop -c cargo test --test clipboard -- --ignored
```

[`fuzz/`](./fuzz) fuzzes request decoding (`crates/kpa/src/frontends/control/proto/`) with `cargo-fuzz`,
in its own Cargo workspace so it's not part of the commands above.
`cargo-fuzz` needs a nightly rustc, which lives in its own `fuzz` dev shell
(`devShells.fuzz` in `flake.nix`) rather than the default one, so it never
touches `cargo build`/`cargo test`/`cargo clippy`:

```sh
nix develop .#fuzz -c cargo fuzz run decode_request -- -max_total_time=180
```

The target feeds random bytes through the same two steps the daemon runs
on a request line: a UTF-8 check, then
`kpa::frontends::control::proto::decode_request`. The
property it checks is that every input returns `Ok` or `Err` — a panic, a
hang, or a timeout/out-of-memory kill is a failure. It does not check that
*valid* requests get handled correctly (no daemon, no databases involved), and
it doesn't exercise the socket's own request-size cap.

Reading the output: a `#N NEW cov: ... ft: ... corp: ...` line means input
`N` reached new code (`cov`/`ft` are coverage counters, `corp` is the
growing set of saved interesting inputs); `pulse` lines are just progress
pings. `Done N runs in Ns` with no `ERROR`/`SUMMARY: ... Sanitizer` line or
panic above it means the run found nothing. A crash prints the panic and
saves the input to `fuzz/artifacts/decode_request/crash-*`; rerun the same
command with that path appended to reproduce it outside libFuzzer's loop.
`fuzz/corpus/` (the saved inputs) is git-ignored and grows across runs.

The Android app's tools (Rust with the Android targets, JDK 17, Gradle and the
Android SDK with its emulator) are in the `android` dev shell, kept apart for
the same reason. `android/dev emulator` starts an emulator in it, and
`android/dev --help` says how:

```sh
nix develop .#android -c android/dev emulator --headless
```

`android/dev emulator` runs as `emulator-5554` unless `--port` says another
(the serial is `emulator-<port>`). `android/dev install` builds the debug app
and installs it on that emulator, or on the one `--serial` or `ANDROID_SERIAL`
names, and `android/dev test` runs the emulator tests on the same one. `android/dev phone`
builds the dev app (`kpa dev`, signed with a key that `android/dev key` makes
outside the repository) and installs it on the phone `adb` reaches; it refuses
a debug build.

`android/dev browsers` refreshes, by hand, the list of browsers kpa trusts with
a page's origin (Google's published list, in `crates/kpa-android/src/browsers.json`,
with its source and date in `browsers.source`); run it before a release. A test
fails on any edit of the list that `browsers.source` doesn't record.

## Try it

[`config.example.toml`](./config.example.toml) points at the throwaway test
fixtures instead of a real database, and its password prompt is a scripted
one-liner, so this needs no GUI and nothing to type. Build the fixtures
first — they're generated, not committed:

```sh
sh crates/kpa/tests/fixture.sh
```

(These assume the dev shell, via `direnv allow` or `nix develop`; otherwise
prefix each command with `nix develop -c` as above.)

Then start the daemon in one terminal:

```sh
cargo run -- serve --config config.example.toml
```

and drive it from another:

```sh
cargo run -- status            # lock state of every configured database
cargo run -- unlock personal   # runs the configured prompt for a password
                                # (or asks on your terminal if there's no
                                # display to prompt on; --tty asks there
                                # even when there is)
cargo run -- list              # every entry in every unlocked database (alias: ls)
cargo run -- list personal     # just the one
cargo run -- pick [query...]   # choose an entry in fzf (which has to be on PATH)
                                # and copy a field: Enter the password, Ctrl+U
                                # the username, Ctrl+L the URL, Ctrl+T the TOTP
                                # code, Ctrl+O one of the entry's fields. It
                                # lists the unlocked databases and fails if
                                # every one is locked
cargo run -- lock personal     # lock one
cargo run -- lock              # lock all of them
cargo run -- ssh keys          # the SSH keys every unlocked database holds, by
                                # the name each is served under, and the
                                # attachments skipped (--full adds the
                                # database, entry and attachment columns;
                                # --database <name> for one; --toml prints a
                                # config block per key instead)
cargo run -- ssh pending       # SSH requests from outside the desktop that
                                # wait for an approval, each with its id
cargo run -- ssh approve <id>  # approve one; the refused command then signs
                                # on its next try
cargo run -- ssh grants        # the signature grants in force, how
                                # long each lasts and how often it was used
                                # (--full for every column)
cargo run -- passkeys          # the passkeys every unlocked database holds, by
                                # site and account, the entries skipped and
                                # why, and how many a locked one held at its
                                # last unlock (alias: pk; --full adds the title,
                                # the key's algorithm, how a sign-in is
                                # approved and whether a page that waits for a
                                # passkey is answered; --toml prints a
                                # [[database.passkey]] block per site to paste
                                # into the config; --database <name> for one)
cargo run -- version           # the CLI's build version, and the running daemon's
```

Each client subcommand prints the daemon's raw JSON response and exits
non-zero when `ok` is `false`. `status`, `passkeys` and the `ssh` commands are
the exception: they print text, and a refusal as an error on stderr. `status`
colours its lines on a terminal, unless `NO_COLOR` is set. `--json`, which every
client command takes, before or after the subcommand, prints the raw JSON
response line for them too; the commands without a text output yet print it either way,
and `version` and `pick`, which have no JSON form, ignore it. The
socket defaults to `$XDG_RUNTIME_DIR/kpa/sock` (on a Mac
`~/Library/Application Support/kpa/sock`); pass `--socket <path>` to both
sides to use a different one.

`pick` is interactive: it prints one line saying what it copied, or a refusal
as an error on stderr. Nothing from a database is written to disk by it: the
list goes to fzf through a pipe.

`version` is the exception: it prints plain text, not JSON, and always
exits `0`. It always prints the CLI's own build version as `client: …`,
then `server: …` for the running daemon's, so an upgrade that replaces the
binary but leaves the old `kpa serve` running shows up as a mismatch
instead of silently serving the previous build. With no daemon reachable,
or one old enough to not report a version, `server:` says so instead —
that's not a failure of the command itself.

The protocol is line-delimited JSON, one request and one response per
connection, so it's typeable by hand:

```sh
echo '{"v":1,"op":"status"}' | socat - UNIX-CONNECT:"$XDG_RUNTIME_DIR/kpa/sock"
```

(On a Mac the path is `$HOME/Library/Application Support/kpa/sock`.)

`serve` logs each unlock, lock and copy to stderr, successes and failures
alike. A copy names the field, the entry's title and the database, never the
secret. Reads (`status`, `list`) are deliberately not logged: they change
nothing, and `list` carries entry titles and usernames, which shouldn't
accumulate in a log. Set the level with `log_level` in the config
(`error`, `warn`, `info` or `debug`) or `serve --log-level`; under systemd the
levels show up as journal priorities, so `journalctl --user -u kpa -p warning`
works. A Mac's launch agent writes the log to `~/Library/Logs/kpa.log`.
