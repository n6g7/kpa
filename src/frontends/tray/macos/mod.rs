//! macOS: the tray as an `NSStatusItem` in the menu bar.
//!
//! The item is AppKit's and lives on the main thread, which runs the event
//! loop (`daemon/macos.rs`); every other thread reaches it through
//! [`main_thread`]. [`run`] builds it there, then waits on the databases'
//! observer and has the main thread draw the state again each time it
//! changes. The icon moves between locked and unlocked through the frames of
//! `animation.rs`, one a timer's tick on the main thread. What the item shows is `menu.rs` and the tray's `lock_shape`; the
//! AppKit objects are `item.rs`. [`Shared`] is what a click, the loop and a
//! finished unlock have in common.
//!
//! A user can hide the item in System Settings (Menu Bar); the item still
//! exists and the daemon works as before.

mod item;

use std::sync::mpsc::Receiver;
use std::sync::{Arc, Mutex, OnceLock};

use dispatch2::MainThreadBound;
use objc2::MainThreadMarker;

use self::item::Item;
use super::animation::FRAME_TIME;
use super::menu::Action;
use super::{Controls, LastError, refresh_when_told};
use crate::log;
use crate::main_thread;

/// Runs the tray for the daemon's life, on the calling thread: `wake` says
/// when the databases changed.
pub(super) fn run(controls: Controls, wake: Receiver<()>) {
    let shared = Arc::new(Shared {
        controls,
        last_error: Mutex::new(None),
        item: OnceLock::new(),
    });
    let built = {
        let shared = Arc::clone(&shared);
        main_thread::run(move || shared.install())
    };
    if built.is_err() {
        // The tray isn't a security goal (`docs/threat-model.md` § 2); it
        // just never appears.
        log::warn(format_args!("tray not started: no main thread event loop"));
        return;
    }
    log::info(format_args!("tray started"));
    refresh_when_told(&wake, || {
        let shared = Arc::clone(&shared);
        if main_thread::run(move || shared.refresh()).is_err() {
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
}

impl Shared {
    /// Puts the item in the menu bar and draws it. Main thread.
    fn install(self: &Arc<Self>) {
        let mtm = MainThreadMarker::new().expect("main_thread::run runs on the main thread");
        let item = MainThreadBound::new(Item::new(mtm, Arc::downgrade(self)), mtm);
        let _ = self.item.set(item);
        self.refresh();
    }

    /// Draws the databases' state again, and starts the icon's animation if
    /// it has frames to play. Main thread.
    fn refresh(self: &Arc<Self>) {
        let mtm = MainThreadMarker::new().expect("main_thread::run runs on the main thread");
        let Some(item) = self.item.get() else { return };
        let animation = {
            let last_error = self.last_error.lock().unwrap_or_else(|e| e.into_inner());
            item.get(mtm)
                .show(&self.controls.snapshot(), last_error.as_ref())
        };
        if let Some(generation) = animation {
            self.tick_later(generation);
        }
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
                self.refresh();
            }
            Action::Unlock(name) => {
                let shared = Arc::clone(self);
                self.controls.start_unlock(&name, move |name, result| {
                    *shared.last_error.lock().unwrap_or_else(|e| e.into_inner()) =
                        result.err().map(|label| (name, label));
                    let again = Arc::clone(&shared);
                    main_thread::run_later(move || again.refresh());
                });
            }
            Action::Quit => std::process::exit(0),
        }
    }
}
