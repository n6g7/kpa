//! `kpa-browser-host`: the native messaging host a browser starts for kpa's
//! extension (`docs/browser.md` § 7.1). It relays the extension's requests,
//! read from stdin, to the browser socket, and writes kpa's answers to stdout.
//!
//! It takes no arguments. The browser passes some of its own (the extension's
//! origin in Chromium, the manifest's path and the extension's id in
//! Firefox), and they are never read: any process of the user could start
//! this program with any.

use std::fs::File;
use std::io;
use std::os::fd::AsFd;
use std::process::ExitCode;

use kpa::frontends::browser::{self, host};
use kpa::hardening;
use kpa::output::report_error;
use kpa::paths::Paths;

fn main() -> ExitCode {
    if let Err(err) = hardening::forbid_core_dumps() {
        report_error(format_args!("marking this process non-dumpable: {err}"));
        return ExitCode::FAILURE;
    }

    let socket = Paths::from_env()
        .runtime_dir
        .map(|runtime_dir| browser::socket_path(&runtime_dir));
    // The descriptors themselves, not `io::stdin()` and `io::stdout()`, whose
    // buffers would keep copies of what passes through them.
    let (input, output) = match (
        io::stdin().as_fd().try_clone_to_owned(),
        io::stdout().as_fd().try_clone_to_owned(),
    ) {
        (Ok(input), Ok(output)) => (File::from(input), File::from(output)),
        (Err(err), _) | (_, Err(err)) => {
            report_error(format_args!("opening stdin and stdout: {err}"));
            return ExitCode::FAILURE;
        }
    };

    match host::run(input, output, socket.as_deref()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            report_error(err);
            ExitCode::FAILURE
        }
    }
}
