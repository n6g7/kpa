//! The Linux backend against a real D-Bus: a private `dbus-daemon` and a mock
//! `org.freedesktop.Notifications` served from the test. Nothing touches the
//! user's session bus.
//!
//! Needs `dbus-daemon` on `PATH` (the flake's devShell provides it).

use std::collections::HashMap;
use std::io::{BufRead, BufReader};
use std::os::unix::fs::PermissionsExt;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use zbus::blocking::Connection;
use zbus::blocking::connection::Builder;
use zbus::zvariant::OwnedValue;

use super::linux::Native;
use super::{Approval, Kind, Notice, Notifier, Settings};
use crate::display_session::{self, DisplaySession, DisplayWriter};

const TIMEOUT: Duration = Duration::from_secs(10);

/// A `dbus-daemon` on a socket inside a temp directory, killed on drop.
struct PrivateBus {
    child: Child,
    address: String,
    dir: tempfile::TempDir,
}

impl PrivateBus {
    /// A bus that starts `org.freedesktop.Notifications` by running
    /// `start_script`, if there is one, and none otherwise.
    fn start(start_script: Option<&str>) -> PrivateBus {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("bus");
        let services = dir.path().join("services");
        std::fs::create_dir(&services).unwrap();
        if let Some(script) = start_script {
            let path = dir.path().join("start-server");
            std::fs::write(&path, format!("#!/bin/sh\n{script}\n")).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
            std::fs::write(
                services.join("notifications.service"),
                format!(
                    "[D-BUS Service]\nName=org.freedesktop.Notifications\nExec={}\n",
                    path.display()
                ),
            )
            .unwrap();
        }
        let config = dir.path().join("bus.conf");
        std::fs::write(
            &config,
            format!(
                "<busconfig>\
                 <type>session</type>\
                 <listen>unix:path={}</listen>\
                 <servicedir>{}</servicedir>\
                 <policy context=\"default\">\
                 <allow send_destination=\"*\" eavesdrop=\"true\"/>\
                 <allow eavesdrop=\"true\"/>\
                 <allow own=\"*\"/>\
                 </policy>\
                 </busconfig>",
                socket.display(),
                services.display()
            ),
        )
        .unwrap();
        let mut child = Command::new("dbus-daemon")
            .args(["--nofork", "--print-address=1"])
            .arg(format!("--config-file={}", config.display()))
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("dbus-daemon not found on PATH; run inside `nix develop`");
        let mut line = String::new();
        BufReader::new(child.stdout.take().unwrap())
            .read_line(&mut line)
            .unwrap();
        let address = line
            .trim()
            .split(',')
            .next()
            .unwrap_or_default()
            .to_string();
        assert!(address.starts_with("unix:"), "no bus address: {line:?}");
        PrivateBus {
            child,
            address,
            dir,
        }
    }

    fn connect(&self) -> Connection {
        Builder::address(self.address.as_str())
            .unwrap()
            .build()
            .unwrap()
    }
}

impl Drop for PrivateBus {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Holds back the mock's `GetCapabilities` while closed, so that a test knows
/// kpa is waiting on the server.
#[derive(Default)]
struct Gate {
    state: Mutex<(bool, usize)>,
    changed: Condvar,
}

impl Gate {
    fn close(&self) {
        self.state.lock().unwrap().0 = true;
    }

    fn open(&self) {
        self.state.lock().unwrap().0 = false;
        self.changed.notify_all();
    }

    /// Called by the mock before it answers.
    fn pass(&self) {
        let mut state = self.state.lock().unwrap();
        state.1 += 1;
        self.changed.notify_all();
        let deadline = Instant::now() + TIMEOUT;
        while state.0 {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                break;
            }
            state = self.changed.wait_timeout(state, left).unwrap().0;
        }
    }

    fn until_asked(&self) {
        let mut state = self.state.lock().unwrap();
        let deadline = Instant::now() + TIMEOUT;
        while state.1 == 0 {
            let left = deadline.saturating_duration_since(Instant::now());
            assert!(!left.is_zero(), "kpa never asked the server");
            state = self.changed.wait_timeout(state, left).unwrap().0;
        }
    }
}

/// What the mock server was sent.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Call {
    Notify { summary: String, body: String },
    Close(u32),
}

struct MockServer {
    calls: Arc<Mutex<Vec<Call>>>,
    gate: Arc<Gate>,
    capabilities: Vec<String>,
}

#[zbus::interface(name = "org.freedesktop.Notifications")]
impl MockServer {
    fn get_capabilities(&self) -> Vec<String> {
        self.gate.pass();
        self.capabilities.clone()
    }

    #[allow(clippy::too_many_arguments)]
    fn notify(
        &self,
        _app_name: &str,
        _replaces_id: u32,
        _app_icon: &str,
        summary: &str,
        body: &str,
        _actions: Vec<String>,
        _hints: HashMap<String, OwnedValue>,
        _expire_timeout: i32,
    ) -> u32 {
        let mut calls = self.calls.lock().unwrap();
        calls.push(Call::Notify {
            summary: summary.to_string(),
            body: body.to_string(),
        });
        calls.len() as u32
    }

    fn close_notification(&self, id: u32) {
        self.calls.lock().unwrap().push(Call::Close(id));
    }
}

struct Rig {
    _bus: PrivateBus,
    _server: Connection,
    calls: Arc<Mutex<Vec<Call>>>,
    gate: Arc<Gate>,
    notifier: Notifier,
    display: DisplayWriter,
}

/// A bus with the mock server on it that advertises `capabilities`, and a
/// notifier posting to it.
fn rig(capabilities: &[&str]) -> Rig {
    let bus = PrivateBus::start(None);
    let calls = Arc::new(Mutex::new(Vec::new()));
    let gate = Arc::new(Gate::default());
    let server = Builder::address(bus.address.as_str())
        .unwrap()
        .name("org.freedesktop.Notifications")
        .unwrap()
        .serve_at(
            "/org/freedesktop/Notifications",
            MockServer {
                calls: Arc::clone(&calls),
                gate: Arc::clone(&gate),
                capabilities: capabilities.iter().map(|c| c.to_string()).collect(),
            },
        )
        .unwrap()
        .build()
        .unwrap();
    let (display, handle) = display_session::channel();
    display.set(DisplaySession::new("1", false, true));
    let notifier = Notifier::new(
        Settings::default(),
        Box::new(Native::on(bus.connect())),
        handle,
    );
    Rig {
        _bus: bus,
        _server: server,
        calls,
        gate,
        notifier,
        display,
    }
}

fn notice() -> Notice {
    Notice {
        kind: Kind::Ssh,
        headline: "kpa: SSH key used".to_string(),
        detail: "Signed with key <b>\"github\"</b> & more".to_string(),
        approval: Approval::NotAsked,
    }
}

fn bodies(calls: &Mutex<Vec<Call>>) -> Vec<String> {
    calls
        .lock()
        .unwrap()
        .iter()
        .filter_map(|call| match call {
            Call::Notify { body, .. } => Some(body.clone()),
            Call::Close(_) => None,
        })
        .collect()
}

#[test]
fn a_post_reaches_the_server_with_its_detail_escaped_where_it_reads_markup() {
    let rig = rig(&["body", "body-markup"]);
    rig.notifier.notice(notice());
    rig.notifier.settle();
    assert_eq!(
        *rig.calls.lock().unwrap(),
        [Call::Notify {
            summary: "kpa: SSH key used".to_string(),
            body: "Signed with key &lt;b&gt;\"github\"&lt;/b&gt; &amp; more".to_string(),
        }]
    );
}

/// The screen locks while kpa waits for the server to say what it shows: the
/// notification is posted with no body.
#[test]
fn a_screen_that_locks_while_the_server_is_asked_what_it_shows_gets_no_body() {
    let rig = rig(&["body"]);
    rig.gate.close();
    rig.notifier.notice(notice());
    rig.gate.until_asked();
    rig.display.set(DisplaySession::new("1", true, true));
    rig.gate.open();
    rig.notifier.settle();
    assert_eq!(bodies(&rig.calls), [""]);
}

/// A suspend, or a lock that logind was only asked for, leaves the display
/// session unmarked, and the post that waits has no body all the same.
#[test]
fn a_user_who_leaves_while_the_server_is_asked_what_it_shows_gets_no_body() {
    let rig = rig(&["body"]);
    rig.gate.close();
    rig.notifier.notice(notice());
    rig.gate.until_asked();
    rig.notifier.user_away();
    rig.gate.open();
    rig.notifier.settle();
    let calls = rig.calls.lock().unwrap();
    assert!(matches!(&calls[0], Call::Notify { body, .. } if body.is_empty()));
    assert_eq!(calls[1], Call::Close(1));
}

/// A server that fails to start when `GetCapabilities` asks for it is not
/// started again for `Notify`: nothing waits between the detail being decided
/// and the call.
#[test]
fn notify_starts_no_server() {
    let bus = PrivateBus::start(Some("echo started >> \"$(dirname \"$0\")/starts\""));
    let (display, handle) = display_session::channel();
    display.set(DisplaySession::new("1", false, true));
    let notifier = Notifier::new(
        Settings::default(),
        Box::new(Native::on(bus.connect())),
        handle,
    );
    notifier.notice(notice());
    notifier.settle();
    let starts = std::fs::read_to_string(bus.dir.path().join("starts")).unwrap();
    assert_eq!(starts.lines().count(), 1, "{starts:?}");
}
