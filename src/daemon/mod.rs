//! Wiring: builds the core and the front ends on it, registers what reacts
//! to a lock, and starts the threads. Nothing else decides what reacts to a
//! lock or in which order.
//!
//! Threads: the main thread (`linux.rs` says what it does for the OS: on
//! Linux, the accept loop of kpa's socket) accepts on kpa's socket and spawns
//! a thread per connection, capped, where a failed spawn drops that connection and nothing
//! else; the agent socket, if a database serves SSH keys, and the browser
//! socket, if a database serves logins or passkeys, each have their own
//! accept thread and per-connection threads; `auto_lock` has four (the logind
//! watcher, the sleep inhibitor's, the loop that reacts to events, the idle
//! tick); the tray has its service's thread and the loop that refreshes it;
//! each clipboard offer has a serving thread and an expiry thread. The core
//! has none: it is plain calls, so a test drives it from one.

#[cfg(target_os = "linux")]
#[path = "linux.rs"]
mod imp;
#[cfg(target_os = "macos")]
#[path = "macos.rs"]
mod imp;

use std::os::unix::net::UnixListener;
use std::sync::Arc;
#[cfg(target_os = "linux")]
use std::sync::mpsc;

use zeroize::Zeroizing;

use crate::clipboard;
use crate::config::Config;
use crate::databases::{Databases, Observer};
use crate::display_session::{self, DisplayHandle};
use crate::frontends::auto_lock;
use crate::frontends::browser::{self, PasskeyApprovals};
use crate::frontends::control::{Api, CopyState};
use crate::frontends::ssh_agent::{self, Agent, SshState};
#[cfg(target_os = "linux")]
use crate::frontends::tray::{self, Tray};
use crate::passkeys::HashCache;
use crate::paths::Paths;
use crate::prompt::{
    self, ChoiceProgram, ConfirmAnswer, ConfirmProgram, Prompt, PromptQueue, SecretProgram,
};
use crate::ssh::approvals::Approvals;
use crate::ssh::keys;
use crate::transport;

/// What tests replace: the clipboard, and how the unlock, SSH agent and passkey
/// prompts ask on screen.
pub struct Backends {
    /// `None` where the OS has no clipboard kpa serves.
    pub clipboard: Option<Box<dyn clipboard::Backend>>,
    pub unlock_prompt: Arc<dyn prompt::Backend<Zeroizing<String>>>,
    /// The SSH agent's confirm prompt, which answers `Allow` or `Deny`.
    pub ssh_agent_prompt: Arc<dyn prompt::Backend<ConfirmAnswer>>,
    /// The passkey approval prompt, whose answer is the index of the line the
    /// user picked.
    pub passkey_prompt: Arc<dyn prompt::Backend<usize>>,
}

impl Backends {
    /// The OS's clipboard and the configured prompt programs.
    pub fn real(config: &Config) -> Backends {
        Backends {
            clipboard: clipboard::system_backend(),
            unlock_prompt: Arc::new(SecretProgram::new(config.password_prompt.clone())),
            ssh_agent_prompt: Arc::new(ConfirmProgram::new(
                config.ssh_agent.confirm_prompt.clone(),
            )),
            passkey_prompt: Arc::new(ChoiceProgram::new(config.passkeys.confirm_prompt.clone())),
        }
    }
}

/// Everything built, nothing running.
pub struct Daemon {
    pub databases: Arc<Databases>,
    api: Arc<Api>,
    agent: Arc<Agent>,
    browser: Arc<browser::Api>,
    /// The tray, until [`Daemon::take_tray`] hands it to its thread. Only
    /// where an OS side draws one.
    #[cfg(target_os = "linux")]
    tray: std::sync::Mutex<Option<Tray>>,
}

/// Builds the core with its observers registered, in this order: what holds
/// a secret or an approval (the clipboard offer, the SSH approvals, the
/// passkey approvals, the agent's keys), then `sleep_hold`, so that when a
/// suspend's lock has let the sleep delay go, every offer has ended and every
/// private key is gone, then the passkey cache's and the tray's, which hold
/// nothing.
///
/// The tray is taken out of the daemon ([`Daemon::take_tray`]) to run once, on
/// a thread of its own: it holds the receiving end of a channel.
pub fn build(
    config: Config,
    paths: Paths,
    backends: Backends,
    display: DisplayHandle,
    sleep_hold: Arc<dyn Observer>,
) -> Daemon {
    let copies = Arc::new(CopyState::new(backends.clipboard));
    let known_hosts = config.ssh_agent.known_hosts.clone();
    let approvals = Arc::new(Approvals::new());
    let ssh = Arc::new(SshState::new(
        keys::cache_dir(&paths),
        config.ssh_agent.backoff,
    ));
    let passkey_cache = Arc::new(HashCache::new(&paths));
    let passkey_approvals = Arc::new(PasskeyApprovals::new());
    #[cfg(target_os = "linux")]
    let (changed, wake) = mpsc::channel();
    let mut databases = Databases::new(config.databases.clone(), config.idle_timeout);
    databases.observe(copies.clone());
    databases.observe(approvals.clone());
    databases.observe(passkey_approvals.clone());
    databases.observe(ssh.clone());
    databases.observe(sleep_hold);
    databases.observe(passkey_cache.clone());
    #[cfg(target_os = "linux")]
    databases.observe(Arc::new(tray::Changed::new(changed)));
    let databases = Arc::new(databases);

    // One prompt on screen at a time, whoever asks.
    let prompts = Arc::new(PromptQueue::new());
    let screen_unlock = Arc::new(Prompt::new(
        Arc::clone(&prompts),
        Arc::clone(&backends.unlock_prompt),
        config.password_prompt_timeout,
    ));
    #[cfg(target_os = "linux")]
    let tray = Tray::new(
        Arc::clone(&databases),
        display.clone(),
        Arc::clone(&screen_unlock),
        wake,
    );
    let api = Arc::new(Api::new(
        Arc::clone(&databases),
        display.clone(),
        Arc::clone(&approvals),
        copies,
        Arc::clone(&prompts),
        backends.unlock_prompt,
        Arc::clone(&passkey_cache),
        &config,
    ));
    let passkey_prompt = Arc::new(Prompt::new(
        Arc::clone(&prompts),
        backends.passkey_prompt,
        config.passkeys_confirm_prompt_timeout(),
    ));
    let browser = Arc::new(browser::Api::new(
        Arc::clone(&databases),
        display.clone(),
        Arc::clone(&screen_unlock),
        passkey_prompt,
        passkey_cache,
        passkey_approvals,
    ));
    let agent = Arc::new(Agent::new(
        Arc::clone(&databases),
        ssh,
        approvals,
        display,
        screen_unlock,
        Prompt::new(
            prompts,
            backends.ssh_agent_prompt,
            config.ssh_agent_confirm_prompt_timeout(),
        ),
        known_hosts,
    ));
    Daemon {
        databases,
        api,
        agent,
        browser,
        #[cfg(target_os = "linux")]
        tray: std::sync::Mutex::new(Some(tray)),
    }
}

impl Daemon {
    /// The tray, once: it runs on a thread of its own.
    #[cfg(target_os = "linux")]
    pub fn take_tray(&self) -> Option<Tray> {
        self.tray.lock().unwrap_or_else(|e| e.into_inner()).take()
    }

    /// Serves kpa's own socket on the calling thread, forever.
    pub fn serve_control(&self, listener: UnixListener) {
        transport::serve(Arc::clone(&self.api), listener);
    }

    /// Serves the SSH agent's socket on the calling thread, forever.
    pub fn serve_agent(&self, listener: UnixListener) {
        ssh_agent::serve(Arc::clone(&self.agent), listener);
    }

    /// Serves the browser socket on the calling thread, forever.
    pub fn serve_browser(&self, listener: UnixListener) {
        transport::serve(Arc::clone(&self.browser), listener);
    }
}

/// Runs the daemon: the lock triggers, the tray, and the SSH agent's and the
/// browser's sockets if there are any, on threads of their own, kpa's own
/// socket on this one.
pub fn serve(
    config: Config,
    paths: Paths,
    control: UnixListener,
    agent: Option<UnixListener>,
    browser: Option<UnixListener>,
) {
    let (writer, display) = display_session::channel();
    let (sleep_hold, auto_lock) = auto_lock::start(writer);
    // The OS watches for a lock only where an OS side exists.
    #[cfg(target_os = "linux")]
    let auto_lock = auto_lock.watching(auto_lock::Source::system());
    let idle_timeout = config.idle_timeout;
    let backends = Backends::real(&config);
    let daemon = build(config, paths, backends, display, Arc::new(sleep_hold));

    let databases = Arc::clone(&daemon.databases);
    std::thread::Builder::new()
        .name("auto-lock".to_string())
        .spawn(move || auto_lock.run(databases, idle_timeout))
        .expect("spawn the auto-lock thread");
    #[cfg(target_os = "linux")]
    if let Some(tray) = daemon.take_tray() {
        std::thread::Builder::new()
            .name("tray".to_string())
            .spawn(move || tray.run())
            .expect("spawn the tray thread");
    }
    if let Some(listener) = agent {
        let agent = Arc::clone(&daemon.agent);
        std::thread::Builder::new()
            .name("ssh-agent".to_string())
            .spawn(move || ssh_agent::serve(agent, listener))
            .expect("spawn the ssh-agent thread");
    }
    if let Some(listener) = browser {
        let browser = Arc::clone(&daemon.browser);
        std::thread::Builder::new()
            .name("browser".to_string())
            .spawn(move || transport::serve(browser, listener))
            .expect("spawn the browser thread");
    }
    imp::run_main_thread(move || daemon.serve_control(control));
}

#[cfg(test)]
mod tests;
