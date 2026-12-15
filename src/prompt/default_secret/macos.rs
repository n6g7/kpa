//! macOS: `osascript`'s `display dialog` with a hidden answer, the one
//! prompt program every Mac has. It prints the typed text and exits non-zero
//! when the user cancels, which is the contract of a prompt program. The
//! script reads the message from the environment (`system attribute`), so
//! the message is neither on the command line nor spliced into the script.

/// The program, by its full path: a launch agent's `PATH` is
/// `/usr/bin:/bin:/usr/sbin:/sbin`, but nothing here relies on it.
const OSASCRIPT: &str = "/usr/bin/osascript";

/// The dialog's script: the message, a hidden answer, a `Cancel` that ends
/// the script with an error, and `OK` as the default button.
const SCRIPT: &str = "display dialog (system attribute \"KPA_PROMPT_MESSAGE\") \
default answer \"\" with hidden answer with title \"kpa\" \
buttons {\"Cancel\", \"OK\"} default button \"OK\" cancel button \"Cancel\"\n\
text returned of result";

pub(super) fn argv() -> Option<Vec<String>> {
    Some(vec![
        OSASCRIPT.to_string(),
        "-e".to_string(),
        SCRIPT.to_string(),
    ])
}

#[cfg(test)]
mod tests {
    use std::process::Command;

    use super::*;

    /// The script compiles, and it takes the message from the environment.
    /// Compiling opens no window.
    #[test]
    fn the_script_compiles_and_reads_the_message_from_the_environment() {
        let dir = std::env::temp_dir().join(format!("kpa-osascript-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("temp dir");
        let status = Command::new("/usr/bin/osacompile")
            .arg("-o")
            .arg(dir.join("prompt.scpt"))
            .arg("-e")
            .arg(SCRIPT)
            .status()
            .expect("osacompile runs");
        std::fs::remove_dir_all(&dir).ok();
        assert!(status.success(), "the script does not compile");
        assert_eq!(argv().expect("a default")[0], OSASCRIPT);
        assert!(SCRIPT.contains("system attribute \"KPA_PROMPT_MESSAGE\""));
    }
}
