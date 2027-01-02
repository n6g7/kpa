//! macOS: the tray as an `NSStatusItem` in the menu bar.
//!
//! The tray is AppKit's `NSStatusItem` and lives on the main thread, which runs the event
//! loop (`daemon/macos.rs`); every other thread reaches it through
//! [`main_thread`]. [`run`] builds it there, then waits on the databases'
//! observer and has the main thread draw the state again each time it
//! changes. The icon moves between locked and unlocked through the frames of
//! `animation.rs`, one a timer's tick on the main thread. What the tray shows is `menu.rs` and the tray's `lock_shape`; the
//! AppKit objects are `item.rs`. [`Shared`] is what a click, the loop and a
//! finished unlock have in common.
//!
//! A user can hide the tray in System Settings (Menu Bar); the tray still
//! exists and the daemon works as before.

mod item;

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::Receiver;
use std::sync::{Arc, Mutex, OnceLock};
use std::thread;

use dispatch2::MainThreadBound;
use objc2::MainThreadMarker;

use self::item::Item;
use super::animation::FRAME_TIME;
use super::menu::Action;
use super::{Controls, LastError, refresh_when_told};
use crate::main_thread;
use kpa_core::databases::Snapshot;
use kpa_core::log;

/// Runs the tray for the daemon's life, on the calling thread: `wake` says
/// when the databases changed.
pub(super) fn run(controls: Controls, wake: Receiver<()>) {
    let shared = Arc::new(Shared {
        controls,
        last_error: Mutex::new(None),
        item: OnceLock::new(),
        tickets: AtomicU64::new(0),
        drawn: AtomicU64::new(0),
    });
    let built = {
        let shared = Arc::clone(&shared);
        let reading = shared.read();
        main_thread::run(move || shared.install(reading))
    };
    if built.is_err() {
        // The tray isn't a security goal (`docs/threat-model.md` § 2); it
        // just never appears.
        log::warn(format_args!("tray not started: no main thread event loop"));
        return;
    }
    log::info(format_args!("tray started"));
    refresh_when_told(&wake, || {
        let reading = shared.read();
        let shared = Arc::clone(&shared);
        if main_thread::run(move || shared.refresh(reading)).is_err() {
            log::warn(format_args!("tray not refreshed: the main thread is busy"));
        }
        true
    });
}

/// What the menu's clicks, the loop and a finished unlock share.
struct Shared {
    controls: Controls,
    last_error: Mutex<Option<LastError>>,
    /// Built on the main thread, once.
    item: OnceLock<MainThreadBound<Item>>,
    /// The tickets [`Shared::read`] has handed out.
    tickets: AtomicU64,
    /// The newest ticket the main thread has drawn.
    drawn: AtomicU64,
}

/// The databases' state as one thread read it, and when: a later ticket was
/// read later.
struct Reading {
    ticket: u64,
    databases: Vec<Snapshot>,
}

impl Shared {
    /// Reads the databases' state, off the main thread, which never takes the
    /// databases' mutex for it: a long read of one database can hold it.
    fn read(&self) -> Reading {
        let ticket = self.tickets.fetch_add(1, Ordering::SeqCst) + 1;
        Reading {
            ticket,
            databases: self.controls.snapshot(),
        }
    }

    /// Puts the tray in the menu bar and draws `reading`. Main thread.
    fn install(self: &Arc<Self>, reading: Reading) {
        let mtm = MainThreadMarker::new().expect("main_thread::run runs on the main thread");
        let item = MainThreadBound::new(Item::new(mtm, Arc::downgrade(self)), mtm);
        let _ = self.item.set(item);
        self.refresh(reading);
    }

    /// Draws `reading`, unless a newer one has been drawn, and starts the
    /// icon's animation if it has frames to play. Main thread.
    fn refresh(self: &Arc<Self>, reading: Reading) {
        if self.drawn.fetch_max(reading.ticket, Ordering::SeqCst) > reading.ticket {
            return;
        }
        let databases = &reading.databases;
        let mtm = MainThreadMarker::new().expect("main_thread::run runs on the main thread");
        let Some(item) = self.item.get() else { return };
        let animation = {
            let last_error = self.last_error.lock().unwrap_or_else(|e| e.into_inner());
            item.get(mtm).show(databases, last_error.as_ref())
        };
        if let Some(generation) = animation {
            self.tick_later(generation);
        }
    }

    /// Reads the databases' state on a thread of its own, then has the main
    /// thread draw it.
    fn refresh_later(self: &Arc<Self>) {
        let shared = Arc::clone(self);
        let _ = thread::Builder::new().spawn(move || {
            let reading = shared.read();
            main_thread::run_later(move || shared.refresh(reading));
        });
    }

    /// Has the main thread show the next frame of animation `generation`
    /// after a frame's time.
    fn tick_later(self: &Arc<Self>, generation: u64) {
        let shared = Arc::clone(self);
        main_thread::run_after(FRAME_TIME, move || {
            let mtm = MainThreadMarker::new().expect("the main queue runs on the main thread");
            let Some(item) = shared.item.get() else {
                return;
            };
            if item.get(mtm).advance(generation) {
                shared.tick_later(generation);
            }
        });
    }

    /// A click on a menu entry. Main thread.
    fn clicked(self: &Arc<Self>, action: Action, _mtm: MainThreadMarker) {
        match action {
            Action::Lock(db) => {
                self.controls.lock(db.as_deref());
                *self.last_error.lock().unwrap_or_else(|e| e.into_inner()) = None;
                self.refresh_later();
            }
            Action::Unlock(name) => {
                let shared = Arc::clone(self);
                self.controls.start_unlock(&name, move |name, result| {
                    *shared.last_error.lock().unwrap_or_else(|e| e.into_inner()) =
                        result.err().map(|label| (name, label));
                    shared.refresh_later();
                });
            }
            Action::Quit => std::process::exit(0),
        }
    }
}
