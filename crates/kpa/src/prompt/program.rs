//! The external-program backends: [`PasswordProgram`] runs a dmenu-style
//! prompt program and reads what it prints; [`ConfirmProgram`] offers one
//! `Allow` and `Deny` and reads which it chose; [`ChoiceProgram`] offers the
//! lines of its choice, or of a confirmation, and reads which one it chose.
//!
//! The prompt program's argv runs exactly as configured; what the prompt is
//! about reaches it through the `KPA_PROMPT_MESSAGE` environment variable
//! instead (`docs/ssh-agent.md` § 6.6).

use std::io::{Error, ErrorKind, Read, Write};
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use zeroize::Zeroizing;

use super::{
    Choice, Confirmation, Decision, MAX_ANSWER_LEN, Program, PromptOutcome, Question, poll_timeout,
};
use crate::spawn_gate::spawn_gate;
use kpa_core::cancel::CancelToken;

/// The environment variable a prompt program finds its message in
/// (`config.example.toml`, `docs/ssh-agent.md` § 6.6). A prompt
/// program that wants it reads the variable directly; one that only takes
/// its prompt text as an argument needs a wrapper script that reads the
/// variable and passes it on, e.g.
/// `["sh", "-c", "exec fuzzel --dmenu --prompt \"$KPA_PROMPT_MESSAGE\""]`.
/// Either way the argv itself runs exactly as configured — kpa never
/// rewrites it.
const PROMPT_MESSAGE_ENV: &str = "KPA_PROMPT_MESSAGE";

/// Where the JSON of a prompt's data reaches it, next to the message.
const PROMPT_DATA_ENV: &str = "KPA_PROMPT_DATA";

/// The version of the data a prompt program gets: a change a consumer can't
/// ignore bumps it, a new field doesn't.
const DATA_VERSION: u32 = 1;

/// What a confirm prompt is offered, one choice per line.
const APPROVAL_CHOICES: &[u8] = b"Allow\nDeny\n";

/// Asks for a password by running a dmenu-style program (`docs/design.md`
/// decision #9), such as the password prompt's argv (`Config::prompt`). The
/// program runs in its own process group. It is killed, with everything it
/// started, at its deadline, or as soon as its token is cancelled, and that holds after it
/// has closed its output too: an answer it printed is dropped.
pub struct PasswordProgram {
    argv: Vec<String>,
}

impl PasswordProgram {
    pub fn new(argv: Vec<String>) -> PasswordProgram {
        PasswordProgram { argv }
    }
}

impl Program<Question> for PasswordProgram {
    /// Returns what the program printed, with its trailing `\n`/`\r`
    /// stripped, since dmenu-style prompts newline-terminate their output.
    ///
    /// The output is read into a zeroizing buffer of fixed size that never
    /// grows. That's the point: `Command::output()` collects into a `Vec`
    /// that reallocates as it fills, and every reallocation frees an unwiped
    /// copy of what it held so far — for a long password, most of it
    /// survived both unlock and lock. Output longer than `MAX_ANSWER_LEN` is
    /// refused rather than accommodated. The copies kpa can't reach are the
    /// ones inside the prompt program itself.
    fn ask(
        &self,
        question: &Question,
        deadline: Option<Instant>,
        cancel: &CancelToken,
    ) -> std::io::Result<PromptOutcome> {
        run(&self.argv, question, deadline, cancel, None)
    }
}

/// Asks for a confirmation by running a dmenu-style program, such as the SSH
/// agent's confirm prompt (`ssh_agent.confirm_prompt`): `Allow` and
/// `Deny` go to its stdin one per line, and exactly `Allow` on stdout is
/// [`Decision::Allow`]; anything else it prints is [`Decision::Deny`].
/// Otherwise run as [`PasswordProgram`] runs its own.
pub struct ConfirmProgram {
    argv: Vec<String>,
}

impl ConfirmProgram {
    pub fn new(argv: Vec<String>) -> ConfirmProgram {
        ConfirmProgram { argv }
    }
}

impl Program<Confirmation> for ConfirmProgram {
    fn ask(
        &self,
        confirmation: &Confirmation,
        deadline: Option<Instant>,
        cancel: &CancelToken,
    ) -> std::io::Result<PromptOutcome<Decision>> {
        let outcome = run(
            &self.argv,
            &confirmation.question,
            deadline,
            cancel,
            Some(APPROVAL_CHOICES),
        )?;
        Ok(outcome.map(|answer| {
            if answer.as_str() == "Allow" {
                Decision::Allow
            } else {
                Decision::Deny
            }
        }))
    }
}

/// Asks which of several lines to take by running a dmenu-style program, such
/// as the passkey prompt (`passkeys.confirm_prompt`): the [`Choice`]'s lines,
/// or a [`Confirmation`]'s (`Allow`, its second way out, `Deny`), go to its
/// stdin, one per line, and the line it prints is the answer, as that line's
/// index. A line that is none of those offered, as when the program prints
/// something of its own or a line kpa didn't offer, is
/// [`PromptOutcome::Cancelled`]: the user picked nothing kpa can act on.
/// Otherwise run as [`PasswordProgram`] runs its own.
pub struct ChoiceProgram {
    argv: Vec<String>,
}

impl ChoiceProgram {
    pub fn new(argv: Vec<String>) -> ChoiceProgram {
        ChoiceProgram { argv }
    }
}

impl Program<Choice> for ChoiceProgram {
    fn ask(
        &self,
        choice: &Choice,
        deadline: Option<Instant>,
        cancel: &CancelToken,
    ) -> std::io::Result<PromptOutcome<usize>> {
        self.pick(&choice.question, &choice.lines, deadline, cancel)
    }
}

impl Program<Confirmation> for ChoiceProgram {
    fn ask(
        &self,
        confirmation: &Confirmation,
        deadline: Option<Instant>,
        cancel: &CancelToken,
    ) -> std::io::Result<PromptOutcome<Decision>> {
        let outcome = self.pick(
            &confirmation.question,
            &confirmation.lines(),
            deadline,
            cancel,
        )?;
        Ok(outcome.and_then(|line| confirmation.decision_of(line)))
    }
}

impl ChoiceProgram {
    /// Runs the program with `lines` on its stdin, and the index of the one it
    /// prints.
    fn pick(
        &self,
        question: &Question,
        lines: &[String],
        deadline: Option<Instant>,
        cancel: &CancelToken,
    ) -> std::io::Result<PromptOutcome<usize>> {
        let mut stdin = lines.join("\n");
        stdin.push('\n');
        let outcome = run(
            &self.argv,
            question,
            deadline,
            cancel,
            Some(stdin.as_bytes()),
        )?;
        Ok(outcome.and_then(|printed| lines.iter().position(|line| line == printed.as_str())))
    }
}

/// Runs `argv` with `question`'s message and data in its environment, and
/// reads what it prints. The data is the question's with `v`, the version of
/// this contract, added. `stdin`, when given, is written before anything is
/// read — a prompt that picks among choices gets them this way, one per
/// line.
fn run(
    argv: &[String],
    question: &Question,
    deadline: Option<Instant>,
    cancel: &CancelToken,
    stdin: Option<&[u8]>,
) -> std::io::Result<PromptOutcome> {
    let Some((program, args)) = argv.split_first() else {
        return Err(Error::new(
            ErrorKind::InvalidInput,
            "prompt command is empty",
        ));
    };
    let Some(cancel) = cancel.watch()? else {
        return Ok(PromptOutcome::Interrupted);
    };
    let mut data = question.data.clone();
    data.insert("v".to_string(), DATA_VERSION.into());
    let data = serde_json::Value::Object(data).to_string();
    // No descriptor a request brought and that isn't close-on-exec yet is
    // inherited by the program (`socket`). The gate is held across the start
    // alone, not while the prompt is up: the `PromptQueue` is what keeps one
    // prompt on screen at a time.
    let gate = spawn_gate();
    let mut child = Command::new(program)
        .args(args)
        .env(PROMPT_MESSAGE_ENV, &question.message)
        .env(PROMPT_DATA_ENV, data)
        .stdin(if stdin.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        // Its own process group, so `kill_prompt` can kill everything it
        // started too, such as a wrapper script's real prompt window.
        .process_group(0)
        .spawn()?;
    drop(gate);

    if let Some(bytes) = stdin {
        // Their asker keeps the lines few and short: the passkey prompt has at
        // most 22, of at most 72 bytes each, under 2 KiB, which a pipe holds
        // many times over (64 KiB on Linux), so this never blocks waiting for
        // the child to start reading.
        if let Some(mut child_stdin) = child.stdin.take() {
            let _ = child_stdin.write_all(bytes);
        }
    }

    let mut buf = Zeroizing::new(vec![0u8; MAX_ANSWER_LEN]);
    let len = match read_prompt(&mut child, &mut buf, deadline, &cancel) {
        Ok(Ok(len)) => len,
        Ok(Err(ended)) => {
            kill_prompt(&mut child);
            return Ok(ended);
        }
        Err(err) => {
            kill_prompt(&mut child);
            return Err(err);
        }
    };

    // The output is closed, but the program may not have exited: it is still
    // bound by the deadline and the token. `buf` is wiped when it drops, on
    // either way out.
    let status = match wait_for_exit(&mut child, deadline, &cancel) {
        Ok(Ok(status)) => status,
        Ok(Err(ended)) => {
            kill_prompt(&mut child);
            return Ok(ended);
        }
        Err(err) => {
            kill_prompt(&mut child);
            return Err(err);
        }
    };
    if !status.success() {
        return Ok(PromptOutcome::Cancelled);
    }

    PromptOutcome::from_output(&buf[..len])
}

/// How often [`wait_for_exit`] looks at the program again between two checks
/// of the deadline and the token: what an ordinary program that exits just
/// after closing its output waits at most.
const EXIT_TICK: Duration = Duration::from_millis(2);

/// Wait for the program to exit once its output has closed, with the same
/// rule as [`read_prompt`]: `TimedOut` at `deadline`, `Interrupted` once
/// `cancel` wakes, and the cancel wins. The program is not reaped when either
/// comes; the caller ends it with [`kill_prompt`].
fn wait_for_exit(
    child: &mut Child,
    deadline: Option<Instant>,
    cancel: &UnixStream,
) -> std::io::Result<Result<std::process::ExitStatus, PromptOutcome>> {
    use rustix::event::{PollFd, PollFlags, poll};

    // The first look doesn't wait: a program that has already exited is
    // answered at once.
    let mut tick = Duration::ZERO;
    loop {
        let mut fds = [PollFd::new(cancel, PollFlags::IN)];
        match poll(&mut fds, Some(&poll_timeout(tick))) {
            Ok(_) | Err(rustix::io::Errno::INTR) => {}
            Err(err) => return Err(err.into()),
        }
        if !fds[0].revents().is_empty() {
            return Ok(Err(PromptOutcome::Interrupted));
        }
        if let Some(status) = child.try_wait()? {
            return Ok(Ok(status));
        }
        tick = match deadline {
            Some(deadline) => {
                let left = deadline.saturating_duration_since(Instant::now());
                if left.is_zero() {
                    return Ok(Err(PromptOutcome::TimedOut));
                }
                left.min(EXIT_TICK)
            }
            None => EXIT_TICK,
        };
    }
}

/// Read the child's stdout into `buf` until EOF, returning how much was
/// read. Errors rather than growing when `buf` fills up. Stops early with
/// `TimedOut` at `deadline`, or `Interrupted` once `cancel`, the token's
/// watch, wakes: either beats the output, so a lock wins over a prompt
/// that answers at the same moment.
fn read_prompt(
    child: &mut Child,
    buf: &mut [u8],
    deadline: Option<Instant>,
    cancel: &UnixStream,
) -> std::io::Result<Result<usize, PromptOutcome>> {
    use rustix::event::{PollFd, PollFlags, poll};

    let mut stdout = child
        .stdout
        .take()
        .ok_or_else(|| Error::other("prompt stdout was not captured"))?;
    let mut len = 0;
    loop {
        if len == buf.len() {
            return Err(Error::new(
                ErrorKind::InvalidData,
                format!("prompt output exceeds {MAX_ANSWER_LEN} bytes"),
            ));
        }
        let left = match deadline {
            Some(deadline) => {
                let left = deadline.saturating_duration_since(Instant::now());
                if left.is_zero() {
                    return Ok(Err(PromptOutcome::TimedOut));
                }
                Some(poll_timeout(left))
            }
            None => None,
        };
        let (output, cancelled) = {
            let mut fds = [
                PollFd::new(&stdout, PollFlags::IN),
                PollFd::new(cancel, PollFlags::IN),
            ];
            match poll(&mut fds, left.as_ref()) {
                Ok(_) => {}
                // A signal interrupted the wait: wait again, for the time
                // left until the same `deadline`.
                Err(rustix::io::Errno::INTR) => continue,
                Err(err) => return Err(err.into()),
            }
            (!fds[0].revents().is_empty(), !fds[1].revents().is_empty())
        };
        if cancelled {
            return Ok(Err(PromptOutcome::Interrupted));
        }
        if !output {
            continue;
        }
        match stdout.read(&mut buf[len..]) {
            Ok(0) => return Ok(Ok(len)),
            Ok(n) => len += n,
            Err(err) if err.kind() == ErrorKind::Interrupted => {}
            Err(err) => return Err(err),
        }
    }
}

/// How long a prompt gets to clean up after `SIGTERM`, such as a wrapper
/// that closes the window a launcher keeps open for it, before `SIGKILL`.
const TERM_GRACE: Duration = Duration::from_secs(1);

/// End the prompt's whole process group, so a wrapper's own prompt window
/// goes too: `SIGTERM` first, then `SIGKILL` once the prompt has exited or
/// [`TERM_GRACE`] is up, then reap the prompt. It runs on the thread that
/// asked, so a lock, which only cancels the prompt's token, never waits for
/// it; only the prompts queued behind this one do. The group is signalled
/// before the reap and the prompt is waited for without being reaped: until
/// then it holds the group's id, so a signal can't reach a recycled one.
fn kill_prompt(child: &mut Child) {
    use rustix::process::{Pid, Signal, WaitId, WaitIdOptions, kill_process_group, waitid};

    if let Some(pid) = i32::try_from(child.id()).ok().and_then(Pid::from_raw) {
        let _ = kill_process_group(pid, Signal::TERM);
        let deadline = Instant::now() + TERM_GRACE;
        while Instant::now() < deadline {
            let exited = waitid(
                WaitId::Pid(pid),
                WaitIdOptions::EXITED | WaitIdOptions::NOWAIT | WaitIdOptions::NOHANG,
            );
            if !matches!(exited, Ok(None)) {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        let _ = kill_process_group(pid, Signal::KILL);
    }
    let _ = child.wait();
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use std::sync::Arc;

    use super::super::{MenuAsker, PasswordAsker, PromptQueue, Surfaces};
    use super::*;
    use crate::prompt::testing::question;
    use kpa_core::cancel::CancelSource;

    /// Held by every test here: each spawns a prompt, and spawning a child
    /// briefly duplicates every open file descriptor into it until it
    /// execs, which would hold up the wake-ups of the queue and cancel
    /// sockets another test is timing.
    static SPAWN_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    fn spawn_lock() -> std::sync::MutexGuard<'static, ()> {
        SPAWN_LOCK.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn sh(script: &str) -> Vec<String> {
        vec!["/bin/sh".into(), "-c".into(), script.into()]
    }

    /// `script` as a prompt with a queue of its own, timing out after
    /// `timeout` seconds.
    fn queued(script: &str, timeout: u64) -> PasswordAsker {
        PasswordAsker::new(
            Arc::new(PromptQueue::new()),
            Arc::new(PasswordProgram::new(sh(script))),
            Duration::from_secs(timeout),
        )
    }

    /// Runs `script` as the prompt with `message`, ending by `deadline`
    /// and with nobody to cancel it.
    fn shown(script: &str, message: &str, deadline: Duration) -> std::io::Result<PromptOutcome> {
        let source = CancelSource::new();
        PasswordProgram::new(sh(script)).ask(
            &question(message),
            Some(Instant::now() + deadline),
            &source.token(),
        )
    }

    /// Runs `script` as the prompt, with a deadline far enough off never to
    /// arrive and an arbitrary message — these tests don't care what it
    /// is.
    fn prompt(script: &str) -> std::io::Result<PromptOutcome> {
        shown(script, "test message", Duration::from_secs(60))
    }

    /// Runs `script` as the confirm prompt.
    fn confirmation(script: &str) -> std::io::Result<PromptOutcome<Decision>> {
        let source = CancelSource::new();
        ConfirmProgram::new(sh(script)).ask(
            &Confirmation::new(question("test message"), "do it"),
            None,
            &source.token(),
        )
    }

    /// A choice that says `message` and offers `lines`.
    fn choice<S: Into<String>>(message: &str, lines: impl IntoIterator<Item = S>) -> Choice {
        Choice::new(question(message), lines)
    }

    #[test]
    fn a_confirm_prompt_allows_only_an_exact_allow() {
        let _spawning = spawn_lock();
        for (script, expected) in [
            ("sed -n 1p", Decision::Allow),
            ("sed -n 2p", Decision::Deny),
            ("echo allow", Decision::Deny),
            ("echo 'Allow now'", Decision::Deny),
        ] {
            assert!(
                matches!(confirmation(script), Ok(PromptOutcome::Answer(a)) if a == expected),
                "{script}"
            );
        }
        assert!(matches!(
            confirmation("exit 1"),
            Ok(PromptOutcome::Cancelled)
        ));
    }

    /// Runs `script` as the choice prompt, offering `lines`.
    fn pick(script: &str, lines: &[&str]) -> std::io::Result<PromptOutcome<usize>> {
        let source = CancelSource::new();
        ChoiceProgram::new(sh(script)).ask(
            &choice("test message", lines.iter().copied()),
            None,
            &source.token(),
        )
    }

    /// The answer is the index of the line the program printed.
    #[test]
    fn a_choice_prompt_answers_with_the_index_of_the_line_it_printed() {
        let _spawning = spawn_lock();
        let lines = ["alice [personal]", "bob [personal]", "Use another", "Deny"];
        for (script, expected) in [
            ("sed -n 1p", 0),
            ("sed -n 2p", 1),
            ("sed -n 4p", 3),
            ("echo 'bob [personal]'", 1),
            ("printf 'Deny\\r\\n'", 3),
            ("printf Deny", 3),
        ] {
            assert!(
                matches!(pick(script, &lines), Ok(PromptOutcome::Answer(i)) if i == expected),
                "{script}"
            );
        }
    }

    /// A line kpa didn't offer is no choice, however close it is to one. The
    /// match is whole and exact.
    #[test]
    fn a_choice_prompt_takes_no_line_it_did_not_offer() {
        let _spawning = spawn_lock();
        let lines = ["alice [personal]", "Deny"];
        for script in [
            "echo mallory",
            "echo deny",
            "echo 'Deny '",
            "echo ' Deny'",
            "echo 'alice'",
            "echo 'alice [personal] (2)'",
            "printf 'alice [personal]\\nDeny\\n'",
            "echo 1",
            "true",
            "echo ''",
        ] {
            assert!(
                matches!(pick(script, &lines), Ok(PromptOutcome::Cancelled)),
                "{script}"
            );
        }
    }

    /// A program that fails is a cancellation, whatever it printed first.
    #[test]
    fn a_choice_prompt_that_fails_is_a_cancellation() {
        let _spawning = spawn_lock();
        for script in ["exit 1", "echo Deny; exit 1"] {
            assert!(
                matches!(pick(script, &["Deny"]), Ok(PromptOutcome::Cancelled)),
                "{script}"
            );
        }
    }

    /// The lines reach the program on its stdin, one each, in order.
    #[test]
    fn the_choices_reach_the_prompt_one_per_line() {
        let _spawning = spawn_lock();
        let dir = tempfile::tempdir().expect("tempdir");
        let seen = dir.path().join("stdin");
        let script = format!("tee '{}' | sed -n 2p", seen.display());

        let outcome = pick(&script, &["alice [personal]", "bob [work]", "Deny"]);

        assert!(
            matches!(outcome, Ok(PromptOutcome::Answer(1))),
            "{outcome:?}"
        );
        assert_eq!(
            std::fs::read_to_string(&seen).expect("read"),
            "alice [personal]\nbob [work]\nDeny\n"
        );
    }

    /// The message and the data reach it as they do any program.
    #[test]
    fn a_choice_prompt_gets_the_message_and_the_data_too() {
        let _spawning = spawn_lock();
        let question = Choice::new(
            Question::new("Sign in?").with("site", "example.org"),
            ["Allow", "Deny"],
        );
        let source = CancelSource::new();
        let script = format!(
            "cat >/dev/null; [ \"${PROMPT_MESSAGE_ENV}\" = 'Sign in?' ] && \
             case \"${PROMPT_DATA_ENV}\" in *'\"site\":\"example.org\"'*) echo Allow;; esac"
        );

        let outcome = ChoiceProgram::new(sh(&script)).ask(&question, None, &source.token());

        assert!(
            matches!(outcome, Ok(PromptOutcome::Answer(0))),
            "{outcome:?}"
        );
    }

    #[test]
    fn an_unanswered_choice_prompt_times_out_and_is_killed() {
        let _spawning = spawn_lock();
        let source = CancelSource::new();
        let started = Instant::now();
        let outcome = ChoiceProgram::new(sh("sleep 30; echo Deny")).ask(
            &choice("test message", ["Deny"]),
            Some(Instant::now() + Duration::from_millis(200)),
            &source.token(),
        );
        assert!(matches!(outcome, Ok(PromptOutcome::TimedOut)));
        assert!(started.elapsed() < Duration::from_secs(5));
    }

    #[test]
    fn cancelling_the_token_interrupts_a_choice_prompt() {
        let _spawning = spawn_lock();
        let source = CancelSource::new();
        let token = source.token();
        let started = Instant::now();
        let outcome = std::thread::scope(|scope| {
            scope.spawn(move || {
                std::thread::sleep(Duration::from_millis(200));
                drop(source);
            });
            ChoiceProgram::new(sh("sleep 30; echo Deny")).ask(
                &choice("test message", ["Deny"]),
                None,
                &token,
            )
        });
        assert!(matches!(outcome, Ok(PromptOutcome::Interrupted)));
        assert!(started.elapsed() < Duration::from_secs(5));
    }

    #[test]
    fn a_choice_prompt_with_an_empty_command_is_an_error() {
        let source = CancelSource::new();
        let outcome = ChoiceProgram::new(Vec::new()).ask(
            &choice("test message", ["Deny"]),
            None,
            &source.token(),
        );
        assert!(outcome.is_err());
    }

    /// Through a prompt, the lines are sanitized and made distinct before the
    /// program sees them, and the answer is matched against what it was shown.
    #[test]
    fn a_choice_prompt_matches_the_lines_as_it_showed_them() {
        let _spawning = spawn_lock();
        let prompt = MenuAsker::new(
            Arc::new(PromptQueue::new()),
            Some(Arc::new(ChoiceProgram::new(sh("sed -n 2p")))),
            Some(Arc::new(ChoiceProgram::new(sh("sed -n 2p")))),
            Duration::from_secs(60),
        );
        let source = CancelSource::new();
        let hostile = "al\u{202e}ice [personal]";

        let outcome = prompt.choose(
            &choice("Which?", [hostile, hostile, "Deny"]),
            &source.token(),
        );

        // The second of two equal lines is numbered, and is the one chosen.
        assert!(
            matches!(outcome, Ok(PromptOutcome::Answer(1))),
            "{outcome:?}"
        );
    }

    #[test]
    fn prompt_output_has_its_line_ending_stripped() {
        let _spawning = spawn_lock();
        let Ok(PromptOutcome::Answer(answer)) = prompt("printf 'hunter2\\r\\n'") else {
            panic!("expected an answer");
        };
        assert_eq!(answer.as_str(), "hunter2");
    }

    #[test]
    fn a_failing_prompt_is_a_cancellation() {
        let _spawning = spawn_lock();
        assert!(matches!(prompt("exit 1"), Ok(PromptOutcome::Cancelled)));
    }

    /// The buffer never grows, so over-long output is an error rather than
    /// a reallocation that would strand an unwiped copy.
    #[test]
    fn over_long_prompt_output_is_refused() {
        let _spawning = spawn_lock();
        let script = format!("head -c {} /dev/zero | tr '\\0' a", MAX_ANSWER_LEN + 1);
        assert!(prompt(&script).is_err());
    }

    #[test]
    fn an_empty_command_is_an_error() {
        let source = CancelSource::new();
        let outcome =
            PasswordProgram::new(Vec::new()).ask(&question("test message"), None, &source.token());
        assert!(outcome.is_err());
    }

    #[test]
    fn an_unanswered_prompt_times_out() {
        let _spawning = spawn_lock();
        let started = Instant::now();
        let outcome = shown(
            "sleep 30; printf hunter2",
            "test message",
            Duration::from_millis(200),
        );
        assert!(matches!(outcome, Ok(PromptOutcome::TimedOut)));
        assert!(started.elapsed() < Duration::from_secs(5));
    }

    #[test]
    fn cancelling_the_token_interrupts_the_prompt() {
        let _spawning = spawn_lock();
        let source = CancelSource::new();
        let token = source.token();
        let started = Instant::now();
        let outcome = std::thread::scope(|scope| {
            scope.spawn(move || {
                std::thread::sleep(Duration::from_millis(200));
                drop(source);
            });
            PasswordProgram::new(sh("sleep 30; printf hunter2")).ask(
                &question("test message"),
                None,
                &token,
            )
        });
        assert!(matches!(outcome, Ok(PromptOutcome::Interrupted)));
        assert!(started.elapsed() < Duration::from_secs(5));
    }

    /// A prompt can be a wrapper that starts the real prompt window. Ending
    /// the prompt ends what it started too, so no window stays on screen.
    #[test]
    fn ending_a_prompt_kills_what_it_started() {
        let _spawning = spawn_lock();
        let dir = tempfile::tempdir().expect("tempdir");
        let marker = dir.path().join("survived");
        let script = format!("(sleep 1; touch '{}') & sleep 30", marker.display());
        let outcome = shown(&script, "test message", Duration::from_millis(200));
        assert!(matches!(outcome, Ok(PromptOutcome::TimedOut)));
        std::thread::sleep(Duration::from_millis(1500));
        assert!(!marker.exists(), "the prompt's child outlived it");
    }

    /// A prompt that cleans up when told to end, such as a wrapper that
    /// closes the window its launcher keeps open, gets to: `SIGTERM` comes
    /// before `SIGKILL`.
    fn cleaning_up(marker: &std::path::Path) -> String {
        format!(
            "trap 'touch \"{}\"; exit 0' TERM; sleep 30 & wait",
            marker.display()
        )
    }

    #[test]
    fn a_prompt_that_times_out_can_clean_up_first() {
        let _spawning = spawn_lock();
        let dir = tempfile::tempdir().expect("tempdir");
        let marker = dir.path().join("cleaned-up");
        let started = Instant::now();
        let outcome = shown(
            &cleaning_up(&marker),
            "test message",
            Duration::from_millis(300),
        );
        assert!(matches!(outcome, Ok(PromptOutcome::TimedOut)));
        assert!(marker.exists(), "the prompt got no chance to clean up");
        assert!(
            started.elapsed() < TERM_GRACE,
            "a prompt that exits on SIGTERM is not waited on for the grace"
        );
    }

    #[test]
    fn a_prompt_that_is_cancelled_can_clean_up_first() {
        let _spawning = spawn_lock();
        let dir = tempfile::tempdir().expect("tempdir");
        let marker = dir.path().join("cleaned-up");
        let source = CancelSource::new();
        let token = source.token();
        let outcome = std::thread::scope(|scope| {
            scope.spawn(move || {
                std::thread::sleep(Duration::from_millis(300));
                drop(source);
            });
            PasswordProgram::new(sh(&cleaning_up(&marker))).ask(
                &question("test message"),
                None,
                &token,
            )
        });
        assert!(matches!(outcome, Ok(PromptOutcome::Interrupted)));
        assert!(marker.exists(), "the prompt got no chance to clean up");
    }

    /// A prompt that ignores `SIGTERM`, with a child that does too, is killed
    /// once the grace is up, and returns no answer.
    #[test]
    fn a_prompt_that_ignores_sigterm_is_killed_after_the_grace() {
        let _spawning = spawn_lock();
        let dir = tempfile::tempdir().expect("tempdir");
        let marker = dir.path().join("survived");
        let script = format!(
            "trap '' TERM; (sleep 2; touch '{}') & printf hunter2; wait",
            marker.display()
        );
        let started = Instant::now();
        let outcome = shown(&script, "test message", Duration::from_millis(300));
        let elapsed = started.elapsed();
        assert!(
            matches!(outcome, Ok(PromptOutcome::TimedOut)),
            "{outcome:?}"
        );
        assert!(elapsed >= TERM_GRACE, "{elapsed:?}");
        assert!(elapsed < TERM_GRACE + Duration::from_secs(3), "{elapsed:?}");
        std::thread::sleep(Duration::from_millis(2200));
        assert!(!marker.exists(), "the prompt's child outlived the kill");
    }

    /// A lock cancels the token and goes on: the grace is the prompt's own,
    /// on the thread that asked, and nothing that locks waits for it.
    #[test]
    fn a_lock_does_not_wait_for_the_grace() {
        let _spawning = spawn_lock();
        let source = CancelSource::new();
        let token = source.token();
        let (locked_in, outcome) = std::thread::scope(|scope| {
            let prompt = scope.spawn(move || {
                PasswordProgram::new(sh("trap '' TERM; sleep 30 & wait")).ask(
                    &question("test message"),
                    None,
                    &token,
                )
            });
            std::thread::sleep(Duration::from_millis(300));
            let started = Instant::now();
            drop(source);
            let locked_in = started.elapsed();
            (locked_in, prompt.join().expect("the prompt's thread"))
        });
        assert!(matches!(outcome, Ok(PromptOutcome::Interrupted)));
        assert!(locked_in < Duration::from_millis(200), "{locked_in:?}");
    }

    /// The message reaches the prompt through the environment rather than
    /// the argv: a prompt that reads `KPA_PROMPT_MESSAGE` sees it verbatim.
    #[test]
    fn the_message_reaches_the_prompt_as_an_environment_variable() {
        let _spawning = spawn_lock();
        let outcome = shown(
            &format!("printf %s \"${PROMPT_MESSAGE_ENV}\""),
            "Unlock personal",
            Duration::from_secs(60),
        );
        let Ok(PromptOutcome::Answer(seen)) = outcome else {
            panic!("expected the message back, got {outcome:?}");
        };
        assert_eq!(seen.as_str(), "Unlock personal");
    }

    /// The data reaches the prompt in `KPA_PROMPT_DATA`, as the JSON of what
    /// it was asked, next to the message, for both programs.
    #[test]
    fn the_data_reaches_the_prompt_as_json_in_its_environment() {
        let _spawning = spawn_lock();
        let question = Question::new("Unlock personal").with("database", "personal");
        let source = CancelSource::new();

        let Ok(PromptOutcome::Answer(seen)) = PasswordProgram::new(sh(&format!(
            "printf %s \"${PROMPT_DATA_ENV}\""
        )))
        .ask(&question, None, &source.token()) else {
            panic!("expected the data back");
        };
        let seen: serde_json::Value = serde_json::from_str(seen.as_str()).expect("JSON");
        assert_eq!(seen, serde_json::json!({"v": 1, "database": "personal"}));

        let Ok(PromptOutcome::Answer(Decision::Allow)) = ConfirmProgram::new(sh(&format!(
            "cat >/dev/null; case \"${PROMPT_DATA_ENV}\" in *'\"database\":\"personal\"'*) echo Allow;; esac"
        )))
        .ask(&Confirmation::new(question.clone(), "do it"), None, &source.token()) else {
            panic!("expected the confirm program to get the data");
        };
    }

    /// The argv runs exactly as configured: nothing in it is rewritten,
    /// even text that looks like it could have been a placeholder.
    #[test]
    fn the_prompt_argv_is_never_rewritten() {
        let _spawning = spawn_lock();
        let outcome = shown(
            "printf %s '{message} literally'",
            "Unlock personal",
            Duration::from_secs(60),
        );
        let Ok(PromptOutcome::Answer(seen)) = outcome else {
            panic!("expected an answer, got {outcome:?}");
        };
        assert_eq!(seen.as_str(), "{message} literally");
    }

    /// Callers of a prompt pass plain text: the prompt program only ever
    /// sees it escaped.
    #[test]
    fn the_message_is_escaped_before_the_prompt_sees_it() {
        let _spawning = spawn_lock();
        let unlock = queued(&format!("printf %s \"${PROMPT_MESSAGE_ENV}\""), 60);
        let source = CancelSource::new();
        let outcome = unlock.password(
            &question("Unlock personal\u{202e}evil"),
            Surfaces::screen(),
            &source.token(),
        );
        let Ok(PromptOutcome::Answer(seen)) = outcome else {
            panic!("expected the message back, got {outcome:?}");
        };
        assert!(!seen.contains('\u{202e}'), "{:?}", seen.as_str());
        assert!(seen.contains("\\u202e"), "{:?}", seen.as_str());
    }

    /// Two prompts for different databases never show at once: the
    /// second waits for the first to finish.
    #[test]
    fn only_one_prompt_at_a_time_across_a_shared_queue() {
        let _spawning = spawn_lock();
        let dir = tempfile::tempdir().expect("tempdir");
        let marker = dir.path().join("marker");
        let overlap = dir.path().join("overlap");
        // Fails (and records an overlap) if another run is already
        // holding `marker` when this one starts.
        let script = format!(
            "if [ -e '{marker}' ]; then touch '{overlap}'; exit 1; fi; \
             touch '{marker}'; sleep 0.3; rm -f '{marker}'; printf ok",
            marker = marker.display(),
            overlap = overlap.display(),
        );
        let unlock = queued(&script, 10);
        let (a, b) = (CancelSource::new(), CancelSource::new());

        let (first, second) = std::thread::scope(|scope| {
            let first =
                scope.spawn(|| unlock.password(&question("a"), Surfaces::screen(), &a.token()));
            std::thread::sleep(Duration::from_millis(50));
            let second =
                scope.spawn(|| unlock.password(&question("b"), Surfaces::screen(), &b.token()));
            (
                first.join().expect("first prompt thread panicked"),
                second.join().expect("second prompt thread panicked"),
            )
        });

        assert!(matches!(first, Ok(PromptOutcome::Answer(_))), "{first:?}");
        assert!(matches!(second, Ok(PromptOutcome::Answer(_))), "{second:?}");
        assert!(!overlap.exists(), "both prompts were on screen at once");
    }

    /// A prompt that never got the screen — still waiting its turn behind
    /// another one — is cancelled the instant its token is, without
    /// waiting for its turn to come up.
    #[test]
    fn a_queued_prompt_is_cancelled_without_ever_being_shown() {
        let _spawning = spawn_lock();
        let dir = tempfile::tempdir().expect("tempdir");
        let marker = dir.path().join("second-ran");
        // The first prompt holds the screen for long enough that the
        // second is still waiting when it gets cancelled; the second, if
        // it ever ran, would leave `marker` behind.
        let script = format!(
            "if [ \"${PROMPT_MESSAGE_ENV}\" = second ]; then touch '{}'; fi; sleep 1; printf ok",
            marker.display()
        );
        let unlock = queued(&script, 10);
        let (first_source, second_source) = (CancelSource::new(), CancelSource::new());
        let second_token = second_source.token();

        let (first, second) = std::thread::scope(|scope| {
            let first = scope.spawn(|| {
                unlock.password(
                    &question("first"),
                    Surfaces::screen(),
                    &first_source.token(),
                )
            });
            std::thread::sleep(Duration::from_millis(100));
            let second = scope
                .spawn(|| unlock.password(&question("second"), Surfaces::screen(), &second_token));
            std::thread::sleep(Duration::from_millis(100));
            let cancelled_at = Instant::now();
            drop(second_source);
            let second = second.join().expect("second prompt thread panicked");
            assert!(
                cancelled_at.elapsed() < Duration::from_millis(900),
                "the queued prompt waited for its turn instead of being cancelled"
            );
            (first.join().expect("first prompt thread panicked"), second)
        });

        assert!(matches!(first, Ok(PromptOutcome::Answer(_))), "{first:?}");
        assert!(
            matches!(second, Ok(PromptOutcome::Interrupted)),
            "{second:?}"
        );
        assert!(!marker.exists(), "a cancelled, still-queued prompt ran");
    }

    /// A program that answers, closes its output and stays.
    const LINGERING: &str = "echo Allow; exec >&-; exec sleep 30";

    /// Asks `kind` of prompt program to run `LINGERING`, cancelling its token
    /// after `cancel_after` or, when that is `None`, ending it at `deadline`.
    fn lingering_outcome(
        kind: usize,
        deadline: Option<Duration>,
        cancel_after: Option<Duration>,
    ) -> String {
        let source = CancelSource::new();
        let token = source.token();
        let deadline = deadline.map(|d| Instant::now() + d);
        std::thread::scope(|scope| {
            if let Some(after) = cancel_after {
                scope.spawn(move || {
                    std::thread::sleep(after);
                    drop(source);
                });
            }
            let q = question("test message");
            match kind {
                0 => format!(
                    "{:?}",
                    PasswordProgram::new(sh(LINGERING)).ask(&q, deadline, &token)
                ),
                1 => format!(
                    "{:?}",
                    ConfirmProgram::new(sh(LINGERING)).ask(
                        &Confirmation::new(q, "do it"),
                        deadline,
                        &token
                    )
                ),
                _ => format!(
                    "{:?}",
                    ChoiceProgram::new(sh(LINGERING)).ask(
                        &choice("test message", ["Allow", "Deny"]),
                        deadline,
                        &token
                    )
                ),
            }
        })
    }

    /// F-07 (`docs/audits/2026-12-26.md`): a program that has answered and
    /// closed its output but not exited is still bound by the deadline.
    #[test]
    fn a_program_that_closed_its_output_still_ends_at_its_deadline() {
        let _spawning = spawn_lock();
        for kind in 0..3 {
            let started = Instant::now();
            let outcome = lingering_outcome(kind, Some(Duration::from_millis(300)), None);
            assert_eq!(outcome, "Ok(TimedOut)", "kind {kind}");
            assert!(started.elapsed() < Duration::from_secs(5), "kind {kind}");
        }
    }

    /// ... and by what cancels the prompt.
    #[test]
    fn a_program_that_closed_its_output_still_ends_when_cancelled() {
        let _spawning = spawn_lock();
        for kind in 0..3 {
            let started = Instant::now();
            let outcome = lingering_outcome(kind, None, Some(Duration::from_millis(300)));
            assert_eq!(outcome, "Ok(Interrupted)", "kind {kind}");
            assert!(started.elapsed() < Duration::from_secs(5), "kind {kind}");
        }
    }

    /// A program that exits a little after its output closes is answered.
    #[test]
    fn a_program_that_exits_just_after_closing_its_output_is_answered() {
        let _spawning = spawn_lock();
        let outcome = shown(
            "printf hunter2; exec >&-; sleep 0.1",
            "test message",
            Duration::from_secs(60),
        );
        let Ok(PromptOutcome::Answer(answer)) = outcome else {
            panic!("expected an answer, got {outcome:?}");
        };
        assert_eq!(answer.as_str(), "hunter2");
    }

    /// The turn of a prompt whose program lingers is given up at its
    /// deadline, so the next prompt goes up.
    #[test]
    fn a_second_prompt_goes_up_once_a_lingering_one_has_ended() {
        let _spawning = spawn_lock();
        let script = format!(
            "if [ \"${PROMPT_MESSAGE_ENV}\" = first ]; then printf hunter2; exec >&-; exec sleep 30; fi; \
             printf second"
        );
        let unlock = queued(&script, 1);
        let (a, b) = (CancelSource::new(), CancelSource::new());
        let started = Instant::now();

        let (first, second) = std::thread::scope(|scope| {
            let first =
                scope.spawn(|| unlock.password(&question("first"), Surfaces::screen(), &a.token()));
            std::thread::sleep(Duration::from_millis(100));
            let second = scope
                .spawn(|| unlock.password(&question("second"), Surfaces::screen(), &b.token()));
            (first.join().expect("first"), second.join().expect("second"))
        });

        assert!(matches!(first, Ok(PromptOutcome::TimedOut)), "{first:?}");
        assert!(
            matches!(second, Ok(PromptOutcome::Answer(ref s)) if s.as_str() == "second"),
            "{second:?}"
        );
        assert!(started.elapsed() < Duration::from_secs(8));
    }
}
