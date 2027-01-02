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
use std::path::PathBuf;
use std::sync::Arc;

use crate::clipboard;
use crate::config::{Config, DatabaseConfigs};
use crate::display_session::{self, DisplayHandle};
use crate::frontends::auto_lock;
use crate::frontends::browser::{self, PasskeyGrants, warn_unmatched};
use crate::frontends::control::{Api, CopyState};
use crate::frontends::ssh_agent::{self, Agent, SshState};
use crate::notify::{self, Notifier};
use crate::password_unlock;
use crate::paths::Paths;
use crate::prompt::{
    ChoiceProgram, ConfirmAsker, ConfirmProgram, MenuAsker, PasswordAsker, PasswordProgram,
    Program, PromptQueue, Question,
};
use crate::ssh::grants::Grants;
use crate::ssh::keys;
use crate::transport;
use kpa_core::databases::{Databases, Observer};
use kpa_core::lock_cause::LockCause;
use kpa_core::passkeys::HashCache;
use kpa_core::password_cache::PasswordCache;

/// What tests replace: the clipboard, the notifications, and the program that
/// asks for the master password.
pub struct Backends {
    /// `None` where the OS has no clipboard kpa serves.
    pub clipboard: Option<Box<dyn clipboard::Backend>>,
    /// Posts the notifications the front ends ask for, and is what
    /// `auto_lock` takes down at a lock, so it is made before either
    /// ([`Backends::real`]'s caller).
    pub notifier: Arc<Notifier>,
    pub unlock: Arc<dyn Program<Question>>,
}

impl Backends {
    /// The OS's clipboard and the configured prompt programs, and `notifier`.
    pub fn real(config: &Config, notifier: Arc<Notifier>) -> Backends {
        Backends {
            clipboard: clipboard::system_backend(),
            notifier,
            unlock: Arc::new(PasswordProgram::new(config.password_prompt.clone())),
        }
    }
}

/// The prompt program that `argv` runs, built by `new`; `None` if `argv` is
/// empty, which names no program.
fn program<P>(argv: &[String], new: fn(Vec<String>) -> P) -> Option<Arc<P>> {
    (!argv.is_empty()).then(|| Arc::new(new(argv.to_vec())))
}

/// Everything built, nothing running.
pub struct Daemon {
    pub databases: Arc<Databases>,
    api: Arc<Api>,
    agent: Arc<Agent>,
    browser: Arc<browser::Api>,
    /// What only the OS side wires in (`linux.rs`: the tray).
    os: imp::Wiring,
}

/// Discards a quick unlock's sealed password for the locks that say so
/// (`password_cache::PasswordCache::on_lock`): the one place a lock reaches
/// the cache, so that no lock path has to remember it.
struct ForgetOnLock(Arc<PasswordCache>);

impl Observer for ForgetOnLock {
    fn during_lock(&self, db: &str, cause: LockCause) {
        self.0.on_lock(db, cause);
    }
}

/// Builds the core with its observers registered, in this order: the sealed
/// password of a quick unlock, which a lock discards before anything else is
/// told, then what holds a secret or an approval (the clipboard offer, the SSH
/// grants, the passkey grants, the agent's keys), then `sleep_hold`, so
/// that when a suspend's lock has let the sleep delay go, every offer has
/// ended and every private key is gone, then the passkey cache's and the
/// tray's, which hold nothing.
///
/// What only an OS has, the tray on Linux, is the OS file's to build and run
/// ([`imp::wire`], [`imp::Wiring::start`]).
pub fn build(
    config: Config,
    paths: Paths,
    backends: Backends,
    display: DisplayHandle,
    sleep_hold: Arc<dyn Observer>,
) -> Daemon {
    // One prompt on screen at a time, whoever asks. The Touch ID sheet takes
    // its turn in the same queue. Nothing is sealed until a typed password has
    // unlocked in this process.
    let prompts = Arc::new(PromptQueue::new());
    let password_cache = Arc::new(password_unlock::password_cache(
        config
            .databases
            .iter()
            .filter_map(|db| Some((db.name.clone(), db.quick_unlock_ttl?))),
        Arc::clone(&prompts),
        config.password_prompt_timeout,
    ));
    build_with(
        config,
        paths,
        backends,
        display,
        sleep_hold,
        prompts,
        password_cache,
    )
}

/// [`build`] over the prompt queue and the password cache it is given, which
/// is how a test puts a fake enclave under the daemon.
fn build_with(
    config: Config,
    paths: Paths,
    backends: Backends,
    display: DisplayHandle,
    sleep_hold: Arc<dyn Observer>,
    prompts: Arc<PromptQueue>,
    password_cache: Arc<PasswordCache>,
) -> Daemon {
    let notifier = backends.notifier;
    let copies = Arc::new(CopyState::new(backends.clipboard));
    let known_hosts = config.ssh_agent.known_hosts.clone();
    let grants = Arc::new(Grants::new());
    let configs = DatabaseConfigs::new(config.databases.clone());
    let ssh = Arc::new(SshState::new(
        keys::cache_dir(&paths),
        config.ssh_agent.backoff,
        configs.clone(),
    ));
    let passkey_cache =
        Arc::new(HashCache::new(passkey_cache_dir(&paths)).reporting(warn_unmatched(&configs)));
    let passkey_grants = Arc::new(PasskeyGrants::new());
    let mut databases = Databases::new(config.database_settings());
    databases.observe(Arc::new(ForgetOnLock(Arc::clone(&password_cache))));
    databases.observe(copies.clone());
    databases.observe(grants.clone());
    databases.observe(passkey_grants.clone());
    databases.observe(ssh.clone());
    databases.observe(sleep_hold);
    databases.observe(passkey_cache.clone());
    let observed = imp::observe(&mut databases);
    let databases = Arc::new(databases);

    // A password typed into a prompt on screen shows the user at it, and so
    // does Touch ID on the quick unlock's sheet: that is what lets
    // notifications show their detail again after a lock that left the display
    // session unmarked.
    password_cache.on_touch_id({
        let notifier = Arc::clone(&notifier);
        move || notifier.user_back()
    });
    let unlock = Arc::new(
        PasswordAsker::new(
            Arc::clone(&prompts),
            backends.unlock,
            config.password_prompt_timeout,
        )
        .on_screen_answer({
            let notifier = Arc::clone(&notifier);
            move || notifier.user_back()
        }),
    );
    // A kind whose `confirm_prompt` is empty has no program, and is left to the
    // device check, where `device_check` is on.
    let mut ssh_approval = ConfirmAsker::new(
        Arc::clone(&prompts),
        program(&config.ssh_agent.confirm_prompt, ConfirmProgram::new).map(|program| program as _),
        config.ssh_agent_confirm_prompt_timeout(),
    );
    // One program asks both the passkeys' confirm prompts and their menus.
    let menus = program(&config.passkeys.confirm_prompt, ChoiceProgram::new);
    let mut passkeys = MenuAsker::new(
        prompts,
        menus.clone().map(|menus| menus as _),
        menus.map(|menus| menus as _),
        config.passkeys_confirm_prompt_timeout(),
    );
    if config.device_check() {
        ssh_approval = ssh_approval.with_device_check();
        passkeys = passkeys.with_device_check();
    }
    let passkeys = Arc::new(passkeys);
    let os = imp::wire(observed, &databases, &display, &unlock, &password_cache);
    let api = Arc::new(Api::new(
        Arc::clone(&databases),
        display.clone(),
        Arc::clone(&grants),
        copies,
        Arc::clone(&unlock),
        Arc::clone(&password_cache),
        Arc::clone(&passkey_cache),
        Arc::clone(&notifier),
        &config,
    ));
    let browser = Arc::new(browser::Api::new(
        Arc::clone(&databases),
        configs,
        display.clone(),
        Arc::clone(&unlock),
        Arc::clone(&password_cache),
        passkeys,
        passkey_cache,
        passkey_grants,
        Arc::clone(&notifier),
    ));
    let agent = Arc::new(Agent::new(
        Arc::clone(&databases),
        ssh,
        grants,
        display,
        unlock,
        Arc::clone(&password_cache),
        ssh_approval,
        known_hosts,
        Arc::clone(&notifier),
    ));
    Daemon {
        databases,
        api,
        agent,
        browser,
        os,
    }
}

/// Where the passkey cache lives: `kpa/passkeys` under `paths`' cache
/// directory, beside the SSH key cache's `kpa/ssh-keys`. `None` without one.
fn passkey_cache_dir(paths: &Paths) -> Option<PathBuf> {
    paths.cache_dir.as_ref().map(|dir| dir.join("kpa/passkeys"))
}

impl Daemon {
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

/// Runs the daemon: auto-lock, the tray, and the SSH agent's and the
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
    let notifier = Arc::new(Notifier::new(
        config.notifications.clone(),
        notify::system_backend(),
        display.clone(),
    ));
    let (sleep_hold, auto_lock) = auto_lock::start(writer, Arc::clone(&notifier));
    let auto_lock = imp::watch(auto_lock);
    let idle_timeout = config.idle_timeout;
    let backends = Backends::real(&config, notifier);
    let daemon = build(config, paths, backends, display, Arc::new(sleep_hold));

    let databases = Arc::clone(&daemon.databases);
    std::thread::Builder::new()
        .name("auto-lock".to_string())
        .spawn(move || auto_lock.run(databases, idle_timeout))
        .expect("spawn the auto-lock thread");
    daemon.os.start();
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
