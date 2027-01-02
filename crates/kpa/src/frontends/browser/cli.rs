//! `kpa browser register` as the command line runs it: find the host on
//! `PATH`, write the host manifests ([`register`]), and say on stdout what was
//! done for each browser.

use std::process::ExitCode;

use super::register;
use crate::output::{print_escaped, report_error};
use crate::paths::Paths;

/// One line per browser that has a configuration directory, saying what was
/// done for it. Fails if the host isn't on `PATH`, or if any manifest could
/// not be written.
pub fn run_register(paths: &Paths) -> ExitCode {
    let Some(host) = std::env::var_os("PATH").and_then(|path| register::find_host(&path)) else {
        report_error(register::Error::HostNotFound);
        return ExitCode::FAILURE;
    };
    let registrations = match register::register(paths, &host) {
        Ok(registrations) => registrations,
        Err(err) => {
            report_error(err);
            return ExitCode::FAILURE;
        }
    };
    if registrations.is_empty() {
        println!("wrote nothing: no supported browser has a configuration directory");
    }
    let mut failed = false;
    for registration in registrations {
        let name = registration.browser.name();
        let manifest = registration.manifest.display();
        match registration.outcome {
            Ok(register::Outcome::Written) => print_escaped(&format!("{name}: wrote {manifest}\n")),
            Ok(register::Outcome::Unchanged) => {
                print_escaped(&format!("{name}: {manifest} is already up to date\n"));
            }
            Ok(register::Outcome::ManagedElsewhere) => {
                print_escaped(&format!(
                    "{name}: {manifest} is managed elsewhere, left alone\n"
                ));
            }
            Err(err) => {
                report_error(format_args!("{name}: writing {manifest}: {err}"));
                failed = true;
            }
        }
    }
    if failed {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    }
}
