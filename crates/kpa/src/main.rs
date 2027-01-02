//! CLI entry point: parses arguments and dispatches. `serve` runs the
//! daemon here directly; every other subcommand goes to [`client`] — one
//! request, and the daemon's raw JSON response line printed verbatim or,
//! for a command with a text view, that view of it; `unlock` passes its
//! terminal along for the daemon to ask for the master password on.

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::SystemTime;

use clap::{Parser, Subcommand};
use kpa::config::Config;
use kpa::daemon;
use kpa::frontends::browser;
use kpa::frontends::control::client::{
    self, Format, lock_report, passkeys_report, ssh_grants_report, ssh_keys_report,
    ssh_requests_report, status_report,
};
use kpa::frontends::control::proto::{
    CopyRequest, IconsRequest, ListRequest, LockRequest, Op, PasskeysReport, PasskeysRequest,
    SshApproveRequest, SshKeysReport, SshKeysRequest, StatusResponse,
};
use kpa::hardening;
use kpa::output::report_error;
use kpa::paths::Paths;
use kpa::socket;
use kpa_core::log::{self, Level, Status};
use uuid::Uuid;

#[derive(Parser)]
#[command(name = "kpa", about = "A small read-only KeePass agent")]
struct Cli {
    /// Socket path. Defaults to `$XDG_RUNTIME_DIR/kpa/sock`.
    #[arg(long, global = true)]
    socket: Option<PathBuf>,

    /// Config file path, `serve` only. Defaults to
    /// `$XDG_CONFIG_HOME/kpa/config.toml`.
    #[arg(short, long, global = true)]
    config: Option<PathBuf>,

    /// Print the daemon's raw JSON response line. `status`, `lock`, `unlock`,
    /// `passkeys` and the `ssh` commands print text without it; the other commands print
    /// the JSON line either way, until they have a text output of their own.
    /// `version` and `pick` have no JSON form and ignore it.
    #[arg(long, global = true)]
    json: bool,

    #[command(subcommand)]
    command: Command,
}

/// What `--log-level` takes: the names of `Level`, listed in the help.
fn level_parser() -> impl clap::builder::TypedValueParser<Value = Level> {
    use clap::builder::{PossibleValue, TypedValueParser as _};
    clap::builder::PossibleValuesParser::new([
        PossibleValue::new("error")
            .help("Something the daemon needed to do failed and it cannot recover"),
        PossibleValue::new("warn")
            .help("Something failed or was refused, and the daemon carried on"),
        PossibleValue::new("info")
            .help("A change in what the daemon is holding: unlock, lock, copy"),
        PossibleValue::new("debug")
            .help("Why the daemon did what it did: prompts, bus state, clipboard offers"),
    ])
    .try_map(|name| name.parse::<Level>())
}

#[derive(Subcommand)]
enum Command {
    /// Run the daemon: bind the socket and serve requests until killed.
    Serve {
        /// How much to log. Defaults to `log_level` in the config file,
        /// then `info`.
        #[arg(long, value_parser = level_parser())]
        log_level: Option<Level>,
    },
    /// Aggregate lock state of every configured database.
    Status,
    /// Unlock one database. The daemon asks for the master password on
    /// screen when the request comes from the desktop; otherwise it asks on
    /// this terminal (`docs/headless.md` § 4).
    Unlock {
        db: String,
        /// Have the daemon ask on this terminal even where it could ask on
        /// screen. What a desktop terminal uses to type the password
        /// instead of using the graphical prompt.
        #[arg(long)]
        tty: bool,
    },
    /// Lock one database, or every database if none is given.
    Lock { db: Option<String> },
    /// List entries: every unlocked database, or just one.
    #[command(visible_alias = "ls")]
    List { db: Option<String> },
    /// The custom icons the listed entries use, as base64 images: every
    /// unlocked database, or just one (`docs/protocol.md` § Icons).
    Icons { db: Option<String> },
    /// Copy one field of one entry to the clipboard; the daemon drops it
    /// again after `clipboard_timeout`. `field` is one of the names `list`
    /// gives for the entry, spelled exactly as it shows: `Password`,
    /// `UserName`, `URL`, `Notes`, `totp` (the current code) or the key of
    /// any other field the entry stores (`docs/protocol.md`).
    #[command(visible_alias = "cp")]
    Copy {
        db: String,
        uuid: Uuid,
        field: String,
    },
    /// Choose an entry of the unlocked databases in fzf, which has to be on
    /// PATH, and copy one of its fields: Enter the password, Ctrl+U the
    /// username, Ctrl+L the URL, Ctrl+T the TOTP code, Ctrl+O one of the
    /// entry's fields chosen in a second fzf. `query` is fzf's initial query
    /// (`docs/design.md` § The picker).
    Pick { query: Vec<String> },
    /// The SSH agent: its keys, and the requests refused for want of an
    /// approval.
    Ssh {
        #[command(subcommand)]
        command: SshCommand,
    },
    /// Show the passkeys the unlocked databases hold, by site and account,
    /// and the entries skipped and why.
    #[command(visible_alias = "pk")]
    Passkeys {
        /// Only this database's passkeys.
        #[arg(long)]
        database: Option<String>,
        /// Print a `[[database.passkey]]` block per site and database
        /// instead, to paste into the config.
        #[arg(long, conflicts_with = "json")]
        toml: bool,
        /// Show every column: the entry's title, the key's algorithm, how a
        /// sign-in with it is approved and whether a page that waits for a
        /// passkey is answered too.
        #[arg(long)]
        full: bool,
    },
    /// Print the version this binary was built from.
    Version,
    /// The browser extension's side of kpa.
    Browser {
        #[command(subcommand)]
        command: BrowserCommand,
    },
}

#[derive(Subcommand)]
enum BrowserCommand {
    /// Write the host manifest each installed browser reads to start
    /// `kpa-browser-host` for kpa's extension, and say which were written.
    /// The host is the one found on PATH, by the path it is found at
    /// (`docs/browser.md` § 9.4).
    Register,
}

#[derive(Subcommand)]
enum SshCommand {
    /// Show the SSH keys the unlocked databases hold, and the attachments
    /// skipped and why (`docs/ssh-agent.md` § 6.4).
    Keys {
        /// Only this database's keys.
        #[arg(long)]
        database: Option<String>,
        /// Print a `[[database.ssh_key]]` block per key instead, to paste
        /// into the config.
        #[arg(long, conflicts_with = "json")]
        toml: bool,
        /// Show every column: the database, the entry and the attachment
        /// too.
        #[arg(long)]
        full: bool,
    },
    /// List the SSH requests that came from outside the desktop and were
    /// refused for want of an approval, each with the id `kpa ssh approve`
    /// takes (`docs/ssh-agent.md` § 6.8). A request nobody approves expires
    /// after 5 minutes.
    Pending,
    /// List the signature grants in force, with how long each
    /// lasts, how it was given and how often it has been used
    /// (`docs/ssh-agent.md` § 6.8). `kpa lock <database>` drops a database's.
    Grants {
        /// Show every column: the database, the forwarding session, the
        /// age, how it was granted, when it was last used and the idle lock.
        #[arg(long)]
        full: bool,
    },
    /// Approve one pending SSH request, by the id `kpa ssh pending` shows;
    /// the command that was refused then works on its next try.
    Approve { id: Uuid },
}

fn main() -> ExitCode {
    dispatch(Cli::parse())
}

/// Everything `main` does once arguments are parsed. Marks this process
/// non-dumpable first, before any subcommand's dispatch can begin. If that
/// fails, this returns without dispatching to anything: `serve` holds
/// secrets and must never run dumpable, and the clients lose nothing by
/// also refusing.
fn dispatch(cli: Cli) -> ExitCode {
    if let Err(err) = hardening::forbid_core_dumps() {
        report_error(format_args!("marking this process non-dumpable: {err}"));
        return ExitCode::FAILURE;
    }

    // The socket and cache locations, read from the
    // environment once. The config path and the Wayland socket are looked
    // up by their own subsystems.
    let paths = Paths::from_env();

    // Reports the CLI's own version unconditionally, then best-efforts the
    // daemon's — so it still works with no `$XDG_RUNTIME_DIR` set and no
    // daemon running, handled before `socket_path` is resolved the way
    // every other subcommand needs it (which would otherwise fail loudly
    // in exactly the case this command has to tolerate quietly).
    if let Command::Version = cli.command {
        return client::run_version(cli.socket.or_else(|| default_socket_path(&paths).ok()));
    }

    // Writes files under the user's home and needs no daemon.
    if let Command::Browser {
        command: BrowserCommand::Register,
    } = cli.command
    {
        return browser::cli::run_register(&paths);
    }

    let socket_path = match cli.socket {
        Some(path) => path,
        None => match default_socket_path(&paths) {
            Ok(path) => path,
            Err(err) => {
                report_error(err);
                return ExitCode::FAILURE;
            }
        },
    };

    let format = if cli.json { Format::Json } else { Format::Text };
    match cli.command {
        Command::Serve { log_level } => run_serve(&socket_path, cli.config, log_level, paths),
        Command::Status => client::run_styled(
            &socket_path,
            Op::Status,
            format,
            |status: StatusResponse, paint| {
                status_report::render(&status, paint, chrono::Local::now())
            },
        ),
        Command::Unlock { db, tty } => client::run_unlock(&socket_path, db, tty, format),
        Command::Lock { db } => client::run_styled(
            &socket_path,
            Op::Lock(LockRequest { db }),
            format,
            |locked: lock_report::Locked, paint| lock_report::locked(&locked, paint),
        ),
        Command::List { db } => client::run_client(&socket_path, Op::List(ListRequest { db })),
        Command::Icons { db } => client::run_client(&socket_path, Op::Icons(IconsRequest { db })),
        Command::Copy { db, uuid, field } => {
            client::run_client(&socket_path, Op::Copy(CopyRequest { db, uuid, field }))
        }
        Command::Pick { query } => client::run_pick(&socket_path, &query),
        Command::Ssh {
            command:
                SshCommand::Keys {
                    database,
                    toml,
                    full,
                },
        } => client::run(
            &socket_path,
            Op::SshKeys(SshKeysRequest { db: database }),
            format,
            |report: SshKeysReport| ssh_keys_report::render(&report, toml, full),
        ),
        Command::Ssh {
            command: SshCommand::Pending,
        } => client::run(
            &socket_path,
            Op::SshPending,
            format,
            |pending: ssh_requests_report::Pending| {
                ssh_requests_report::render(&pending, SystemTime::now())
            },
        ),
        Command::Ssh {
            command: SshCommand::Grants { full },
        } => client::run(
            &socket_path,
            Op::SshGrants,
            format,
            |grants: ssh_grants_report::Grants| {
                ssh_grants_report::render(&grants, SystemTime::now(), full)
            },
        ),
        Command::Ssh {
            command: SshCommand::Approve { id },
        } => client::run(
            &socket_path,
            Op::SshApprove(SshApproveRequest { id }),
            format,
            |approved: ssh_requests_report::Approved| ssh_requests_report::approved(id, &approved),
        ),
        Command::Passkeys {
            database,
            toml,
            full,
        } => client::run(
            &socket_path,
            Op::Passkeys(PasskeysRequest { db: database }),
            format,
            |report: PasskeysReport| passkeys_report::render(&report, toml, full),
        ),
        Command::Version | Command::Browser { .. } => {
            unreachable!("handled above, before socket_path is resolved")
        }
    }
}

/// The main socket's default: `kpa/sock` under the runtime directory.
fn default_socket_path(paths: &Paths) -> Result<PathBuf, String> {
    paths
        .runtime_dir
        .as_ref()
        .map(|dir| dir.join("kpa").join("sock"))
        .ok_or_else(|| {
            "XDG_RUNTIME_DIR is not set to an absolute path; pass --socket explicitly".to_string()
        })
}

fn run_serve(
    socket_path: &Path,
    config_path: Option<PathBuf>,
    log_level: Option<Level>,
    paths: Paths,
) -> ExitCode {
    // `dispatch` already marked this process non-dumpable, before it ever
    // reached this subcommand.
    let config = match Config::load(config_path.as_deref(), &paths) {
        Ok(config) => config,
        Err(err) => {
            report_error(err);
            return ExitCode::FAILURE;
        }
    };

    let listener = match socket::bind_socket(socket_path) {
        Ok(listener) => listener,
        Err(err) => {
            report_error(format_args!("binding {}: {err}", socket_path.display()));
            return ExitCode::FAILURE;
        }
    };

    // The SSH agent's socket (`docs/ssh-agent.md` § 7), bound only once a
    // database serves SSH keys.
    let agent = if config.databases.iter().any(|cfg| cfg.serve_ssh_keys) {
        let Some(path) = config.ssh_agent.socket_path(paths.runtime_dir.as_deref()) else {
            report_error(
                "ssh_agent.socket is unset and XDG_RUNTIME_DIR is not set to an absolute path; \
                 a database has serve_ssh_keys = true, so the SSH agent socket needs one",
            );
            return ExitCode::FAILURE;
        };
        match socket::bind_socket(&path) {
            Ok(listener) => Some((path, listener)),
            Err(err) => {
                report_error(format_args!(
                    "binding the ssh agent socket {}: {err}",
                    path.display()
                ));
                return ExitCode::FAILURE;
            }
        }
    } else {
        None
    };

    // The browser socket (`docs/browser.md` § 7.3), at a path of its own that
    // the native messaging host finds without a config, bound when a database
    // serves logins or passkeys. Without a runtime directory there is nowhere
    // for the host to look, so there is no socket (a headless setup runs that
    // way), and the intro says so.
    let serves_browser = config
        .databases
        .iter()
        .any(|cfg| cfg.serve_logins || cfg.serve_passkeys);
    let browser = match paths.runtime_dir.as_deref() {
        Some(runtime_dir) if serves_browser => {
            let path = browser::socket_path(runtime_dir);
            match socket::bind_socket(&path) {
                Ok(listener) => Some((path, listener)),
                Err(err) => {
                    report_error(format_args!(
                        "binding the browser socket {}: {err}",
                        path.display()
                    ));
                    return ExitCode::FAILURE;
                }
            }
        }
        _ => None,
    };

    let level = log_level.unwrap_or(config.log_level);
    log::set_level(level);
    // Each socket's path, or why there is none: what a user wonders when one
    // they expect isn't there.
    let served = |path: &Path| (path.display().to_string(), Status::On);
    let (control_row, control_status) = served(socket_path);
    let (agent_row, agent_status) = match &agent {
        Some((path, _)) => served(path),
        None => (
            "off: no database sets serve_ssh_keys".to_string(),
            Status::Off,
        ),
    };
    let (browser_row, browser_status) = match &browser {
        Some((path, _)) => served(path),
        None if !serves_browser => (
            "off: every database sets serve_logins = false and none sets serve_passkeys = true"
                .to_string(),
            Status::Off,
        ),
        None => (
            "off: XDG_RUNTIME_DIR is not set to an absolute path".to_string(),
            Status::Off,
        ),
    };
    let databases: Vec<&str> = config.databases.iter().map(|db| db.name.as_str()).collect();
    let mut rows = vec![
        ("Version", format!("kpa {}", kpa::VERSION), Status::Plain),
        ("Control socket", control_row, control_status),
        ("SSH agent socket", agent_row, agent_status),
        ("Browser socket", browser_row, browser_status),
        ("Databases", databases.join(", "), Status::Plain),
        ("Log level", level.name().to_string(), Status::Plain),
    ];
    if config.ssh_approvals_rest_on_device_check() {
        rows.push((
            "Approvals",
            "SSH signatures rest on Touch ID alone: ssh_agent.confirm_prompt is not set, \
             so one is refused where no check can be made"
                .to_string(),
            Status::Off,
        ));
    }
    let rows: Vec<_> = rows
        .iter()
        .map(|(label, value, status)| (*label, value.as_str(), *status))
        .collect();
    log::intro("kpa starting up", &rows);
    let agent = agent.map(|(_, listener)| listener);
    let browser = browser.map(|(_, listener)| listener);
    daemon::serve(config, paths, listener, agent, browser);
    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use clap::Parser as _;

    use super::{Cli, Command};

    /// `pk` is `passkeys`, with its options.
    #[test]
    fn pk_is_an_alias_of_passkeys() {
        let cli = Cli::try_parse_from(["kpa", "pk", "--database", "work", "--full"])
            .expect("`pk` parses");

        let Command::Passkeys {
            database,
            toml,
            full,
        } = cli.command
        else {
            panic!("`pk` is not `passkeys`");
        };
        assert_eq!(database.as_deref(), Some("work"));
        assert!(!toml);
        assert!(full);
    }

    /// `--toml` prints blocks for a file, which the daemon's raw answer, what
    /// `--json` prints, is not.
    #[test]
    fn toml_is_refused_with_json() {
        let cli = Cli::try_parse_from(["kpa", "passkeys", "--toml"]).expect("`--toml` parses");
        let Command::Passkeys { toml, .. } = cli.command else {
            panic!("not `passkeys`");
        };
        assert!(toml);

        let err = Cli::try_parse_from(["kpa", "passkeys", "--toml", "--json"])
            .err()
            .expect("`--toml` with `--json` is refused");
        assert_eq!(err.kind(), clap::error::ErrorKind::ArgumentConflict);
    }

    /// `dispatch` marks a client non-dumpable too, not just the daemon, and
    /// does it before the subcommand runs. This drives it down the `Unlock`
    /// arm and checks the process is already non-dumpable by the time it
    /// gets there. The socket points nowhere, so `send_request` fails at
    /// connect and this never passes a terminal along — nothing to hang on
    /// if one is attached.
    #[cfg(target_os = "linux")]
    #[test]
    fn the_unlock_path_marks_itself_non_dumpable_before_dispatch() {
        use std::path::PathBuf;

        use rustix::process::{DumpableBehavior, dumpable_behavior, set_dumpable_behavior};

        use super::dispatch;

        // A known starting state.
        set_dumpable_behavior(DumpableBehavior::Dumpable)
            .expect("prctl(PR_SET_DUMPABLE) should succeed");

        dispatch(Cli {
            socket: Some(PathBuf::from("/nonexistent-kpa-f01-test/sock")),
            config: None,
            json: false,
            command: Command::Unlock {
                db: "test".to_string(),
                tty: false,
            },
        });

        assert_eq!(
            dumpable_behavior().expect("prctl(PR_GET_DUMPABLE) should succeed"),
            DumpableBehavior::NotDumpable
        );
    }
}
