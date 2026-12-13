//! Linux: the tray icon as a StatusNotifierItem over D-Bus, via `ksni`.
//!
//! [`item_status`], [`tool_tip`], [`fallback_icon`] and [`build_menu`] are
//! pure functions of the databases' [`Snapshot`]s, tested below with no bus.
//! [`run`] owns `ksni`'s service loop.
//!
//! `icon_name` stays empty everywhere (item, tooltip, menu items);
//! [`fallback_icon`] decodes the PNGs in `assets/tray/`, drawn ahead of time
//! by `assets/icon/generate.py`. `MENU_ON_ACTIVATE`
//! stays unset — the host shows the menu on its own terms — and
//! [`item_status`] never returns `Passive`, which real hosts hide or dim.

use std::sync::mpsc::Receiver;

use ksni::blocking::{Handle, TrayMethods};
use ksni::menu::{StandardItem, SubMenu};
use ksni::{MenuItem, OfflineReason, ToolTip};

use super::{
    Controls, LastError, LockShape, any_unlocked, lock_shape, refresh_when_told, status_lines,
};
use crate::databases::Snapshot;
use crate::log;

/// Runs the tray's service for the daemon's life, on the calling thread:
/// `wake` says when the databases changed.
pub(super) fn run(controls: Controls, wake: Receiver<()>) {
    let item = TrayItem::new(controls);
    // `assume_sni_available` routes a missing StatusNotifierWatcher to
    // `TrayItem::watcher_offline` instead of failing `spawn` outright, so
    // `kpa serve` started ahead of a tray host (e.g. by systemd) keeps
    // waiting instead of giving up on the tray for the daemon's life.
    let handle = match item.assume_sni_available(true).spawn() {
        Ok(handle) => handle,
        // No session bus at all, or a D-Bus error other than the missing
        // watcher. Not fatal: the tray isn't a security goal
        // (`docs/threat-model.md` § 2); it just never appears.
        Err(err) => {
            log::warn(format_args!("tray not started: {err}"));
            return;
        }
    };

    // `spawn` succeeds both when the item registered with the watcher and
    // when there was no watcher yet, which `watcher_offline` has already
    // said: this line without a "no tray host" one before it means it
    // registered, and `watcher_online` says when a host comes back.
    log::info(format_args!("tray started"));

    // Give the item its own handle, so a finished background unlock
    // (`TrayItem::start_unlock`) can tell `ksni` to refresh.
    let for_item = handle.clone();
    handle.update(move |item| item.handle = Some(for_item));

    // `None` means the service shut down (watcher gone, or "Quit").
    refresh_when_told(&wake, || handle.update(|_| {}).is_some());
}

/// The `ksni::Tray` implementor. No internal locking: `ksni` already
/// serializes every call and `Handle::update` closure on this value.
struct TrayItem {
    controls: Controls,
    /// Set once, right after `spawn`.
    handle: Option<Handle<TrayItem>>,
    last_error: Option<LastError>,
}

impl ksni::Tray for TrayItem {
    fn id(&self) -> String {
        "kpa".to_string()
    }

    fn title(&self) -> String {
        "kpa".to_string()
    }

    fn icon_pixmap(&self) -> Vec<ksni::Icon> {
        fallback_icon(&self.controls.snapshot(), self.last_error.is_some())
    }

    fn status(&self) -> ksni::Status {
        item_status(&self.controls.snapshot(), self.last_error.is_some())
    }

    fn tool_tip(&self) -> ToolTip {
        tool_tip(&self.controls.snapshot(), self.last_error.as_ref())
    }

    fn menu(&self) -> Vec<MenuItem<Self>> {
        build_menu(&self.controls.snapshot(), self.last_error.as_ref())
    }

    // A watcher coming and going (no tray host at all, or a panel
    // restarting) is a normal lifecycle event, not a failure: `Tray::run`'s
    // loop keeps the service alive either way, and `ksni` re-registers the
    // item on its own once a watcher reappears. Only a real "Quit"
    // (`build_menu`'s `std::process::exit`) ends the daemon.
    fn watcher_online(&self) {
        log::info(format_args!("tray registered"));
    }

    fn watcher_offline(&self, reason: OfflineReason) -> bool {
        match reason {
            OfflineReason::No => {
                log::info(format_args!("no tray host; waiting for one"));
            }
            OfflineReason::Error(err) => {
                log::info(format_args!("no tray host yet: {err}"));
            }
            // `OfflineReason` is `#[non_exhaustive]`; treat anything
            // future versions of `ksni` add the same as `No`.
            _ => {
                log::info(format_args!("no tray host; waiting for one"));
            }
        }
        true
    }
}

impl TrayItem {
    fn new(controls: Controls) -> TrayItem {
        TrayItem {
            controls,
            handle: None,
            last_error: None,
        }
    }

    /// "Lock all" and "Lock".
    fn trigger_lock(&mut self, db: Option<&str>) {
        self.controls.lock(db);
        self.last_error = None;
    }

    /// "Unlock": the controls run it on a thread of its own, and the cloned
    /// handle lets that thread refresh `ksni` once done.
    fn start_unlock(&mut self, name: &str) {
        let handle = self.handle.clone();
        self.controls.start_unlock(name, move |name, result| {
            let Some(handle) = handle else { return };
            handle.update(move |item| {
                item.last_error = result.err().map(|label| (name, label));
            });
        });
    }
}

/// Error → `NeedsAttention`; otherwise always `Active`, never `Passive`
/// (which real hosts hide or dim — see this module's doc).
fn item_status(_databases: &[Snapshot], has_error: bool) -> ksni::Status {
    if has_error {
        ksni::Status::NeedsAttention
    } else {
        ksni::Status::Active
    }
}

/// The tooltip: [`status_lines`].
fn tool_tip(databases: &[Snapshot], last_error: Option<&LastError>) -> ToolTip {
    ToolTip {
        icon_name: String::new(),
        icon_pixmap: fallback_icon(databases, last_error.is_some()),
        title: "kpa".to_string(),
        description: status_lines(databases, last_error).join("\n"),
    }
}

/// Embedded PNGs per state, smallest size first — see `assets/icon/generate.py`.
const LOCKED_PNGS: [&[u8]; 3] = [
    include_bytes!("../../../assets/tray/locked-22.png"),
    include_bytes!("../../../assets/tray/locked-32.png"),
    include_bytes!("../../../assets/tray/locked-44.png"),
];
const UNLOCKED_PNGS: [&[u8]; 3] = [
    include_bytes!("../../../assets/tray/unlocked-22.png"),
    include_bytes!("../../../assets/tray/unlocked-32.png"),
    include_bytes!("../../../assets/tray/unlocked-44.png"),
];
const ERROR_PNGS: [&[u8]; 3] = [
    include_bytes!("../../../assets/tray/error-22.png"),
    include_bytes!("../../../assets/tray/error-32.png"),
    include_bytes!("../../../assets/tray/error-44.png"),
];

/// Decodes one embedded PNG into the ARGB32 `ksni::Icon` StatusNotifierItem
/// wants (alpha first, network byte order). Always RGBA8 — `generate.py`'s
/// own output — so a decode or color-type failure means a stale `.png`.
fn decode_icon(png: &[u8]) -> ksni::Icon {
    let mut reader = png::Decoder::new(png)
        .read_info()
        .expect("every embedded tray PNG is well-formed");
    let mut buf = vec![0; reader.output_buffer_size()];
    let info = reader
        .next_frame(&mut buf)
        .expect("every embedded tray PNG decodes to its own header");
    assert_eq!(
        info.color_type,
        png::ColorType::Rgba,
        "assets/icon/generate.py always produces RGBA8 PNGs"
    );
    let mut data = Vec::with_capacity(buf.len());
    let (pixels, _) = buf[..info.buffer_size()].as_chunks::<4>();
    for &[r, g, b, a] in pixels {
        data.extend_from_slice(&[a, r, g, b]);
    }
    ksni::Icon {
        width: info.width as i32,
        height: info.height as i32,
        data,
    }
}

/// The tray's padlock glyph, in [`lock_shape`]'s state, at three sizes
/// (smallest first) for `Tray::icon_pixmap` and `ToolTip::icon_pixmap`.
fn fallback_icon(databases: &[Snapshot], has_error: bool) -> Vec<ksni::Icon> {
    let pngs = match lock_shape(databases, has_error) {
        LockShape::Locked => &LOCKED_PNGS,
        LockShape::Unlocked => &UNLOCKED_PNGS,
        LockShape::Error => &ERROR_PNGS,
    };
    pngs.iter().map(|png| decode_icon(png)).collect()
}

/// `docs/design.md` § Front ends (the tray): one submenu per database (Lock, Unlock —
/// only the applicable one enabled), then Lock all, then Quit. A free
/// function so it's testable against a plain `&[Snapshot]`.
fn build_menu(databases: &[Snapshot], last_error: Option<&LastError>) -> Vec<MenuItem<TrayItem>> {
    let mut items: Vec<MenuItem<TrayItem>> = databases
        .iter()
        .map(|db| {
            let lock_name = db.name.clone();
            let unlock_name = db.name.clone();
            let label = if last_error.is_some_and(|(err_db, _)| err_db == &db.name) {
                format!("{} (unlock failed)", db.name)
            } else {
                db.name.clone()
            };
            MenuItem::SubMenu(SubMenu {
                label,
                submenu: vec![
                    MenuItem::Standard(StandardItem {
                        label: "Lock".to_string(),
                        enabled: !db.is_locked(),
                        activate: Box::new(move |item: &mut TrayItem| {
                            item.trigger_lock(Some(&lock_name))
                        }),
                        ..Default::default()
                    }),
                    MenuItem::Standard(StandardItem {
                        label: "Unlock".to_string(),
                        enabled: db.is_locked(),
                        activate: Box::new(move |item: &mut TrayItem| {
                            item.start_unlock(&unlock_name)
                        }),
                        ..Default::default()
                    }),
                ],
                ..Default::default()
            })
        })
        .collect();

    if !databases.is_empty() {
        items.push(MenuItem::Separator);
    }
    items.push(MenuItem::Standard(StandardItem {
        label: "Lock all".to_string(),
        enabled: any_unlocked(databases),
        activate: Box::new(|item: &mut TrayItem| item.trigger_lock(None)),
        ..Default::default()
    }));
    items.push(MenuItem::Separator);
    items.push(MenuItem::Standard(StandardItem {
        label: "Quit".to_string(),
        activate: Box::new(|_: &mut TrayItem| std::process::exit(0)),
        ..Default::default()
    }));

    items
}

#[cfg(test)]
mod tests {
    use std::sync::mpsc::Receiver;
    use std::sync::{Arc, Mutex, mpsc};
    use std::thread;
    use std::time::Duration;

    use super::super::testing::{self, locked, unlocked};
    use super::*;
    use crate::databases::Databases;
    use crate::databases::testing::TestEntry;

    /// A real `Databases` behind a `TrayItem`.
    struct Fixture {
        item: TrayItem,
        databases: Arc<Databases>,
        wake: Receiver<()>,
    }

    fn fixture(names: &[&str]) -> Fixture {
        let fx = testing::fixture(names);
        Fixture {
            item: TrayItem::new(fx.controls),
            databases: fx.databases,
            wake: fx.wake,
        }
    }

    #[test]
    fn the_icon_is_locked_when_every_database_is_locked() {
        let databases = [locked("personal"), locked("work")];
        assert_eq!(lock_shape(&databases, false), LockShape::Locked);
        assert_eq!(item_status(&databases, false), ksni::Status::Active);
    }

    #[test]
    fn the_icon_is_unlocked_once_anything_is_unlocked() {
        let databases = [locked("personal"), unlocked("work", 3)];
        assert_eq!(lock_shape(&databases, false), LockShape::Unlocked);
        assert_eq!(item_status(&databases, false), ksni::Status::Active);
    }

    #[test]
    fn tray_never_advertises_a_named_icon() {
        let fx = fixture(&[]);
        assert_eq!(ksni::Tray::icon_name(&fx.item), "");
        assert_eq!(tool_tip(&[], None).icon_name, "");
    }

    #[test]
    fn the_fallback_icon_is_a_padlock_that_tracks_state() {
        let locked_icon = &fallback_icon(&[locked("personal")], false)[0];
        assert_eq!((locked_icon.width, locked_icon.height), (22, 22));
        assert_eq!(locked_icon.data.len(), 22 * 22 * 4);

        let corner = 0; // pixel (0, 0): transparent, outside the padlock.
        assert_eq!(locked_icon.data[corner], 0);
        let body = (22 * 16 + 11) * 4; // pixel (11, 16): inside the body.
        assert_eq!(locked_icon.data[body], 0xff);

        let unlocked_icon = &fallback_icon(&[unlocked("personal", 1)], false)[0];
        let error_icon = &fallback_icon(&[locked("personal")], true)[0];
        assert_ne!(locked_icon.data, unlocked_icon.data);
        assert_ne!(locked_icon.data, error_icon.data);
        assert_ne!(unlocked_icon.data, error_icon.data);
    }

    #[test]
    fn the_fallback_icon_includes_larger_sizes() {
        let sizes: Vec<(i32, i32)> = fallback_icon(&[locked("personal")], false)
            .iter()
            .map(|icon| (icon.width, icon.height))
            .collect();
        assert_eq!(sizes, vec![(22, 22), (32, 32), (44, 44)]);
    }

    #[test]
    fn every_embedded_png_decodes_to_its_own_size() {
        for pngs in [&LOCKED_PNGS, &UNLOCKED_PNGS, &ERROR_PNGS] {
            for (bytes, want) in pngs.iter().zip([22, 32, 44]) {
                let icon = decode_icon(bytes);
                assert_eq!((icon.width, icon.height), (want, want));
                assert_eq!(icon.data.len(), (want * want * 4) as usize);
            }
        }
    }

    #[test]
    fn no_state_is_ever_passive() {
        for databases in [
            [].as_slice(),
            &[locked("personal")],
            &[unlocked("personal", 1)],
            &[locked("personal"), unlocked("work", 1)],
        ] {
            for has_error in [false, true] {
                assert_ne!(item_status(databases, has_error), ksni::Status::Passive);
            }
        }
    }

    #[test]
    fn an_error_overrides_the_lock_state_in_the_icon() {
        let databases = [unlocked("personal", 3)];
        assert_eq!(lock_shape(&databases, true), LockShape::Error);
        assert_eq!(item_status(&databases, true), ksni::Status::NeedsAttention);
    }

    #[test]
    fn the_tooltip_lists_every_database_and_its_state() {
        let databases = [locked("personal"), unlocked("work", 12)];
        let tip = tool_tip(&databases, None);
        assert_eq!(tip.title, "kpa");
        assert_eq!(
            tip.description,
            "personal: locked\nwork: unlocked (12 entries)"
        );
    }

    #[test]
    fn the_tooltip_names_a_failed_unlock_by_its_label_alone() {
        let databases = [locked("personal")];
        let error = ("personal".to_string(), "wrong_credentials");
        let tip = tool_tip(&databases, Some(&error));
        assert!(
            tip.description
                .ends_with("personal: unlock failed (wrong_credentials)")
        );
    }

    fn labels(items: &[MenuItem<TrayItem>]) -> Vec<&str> {
        items
            .iter()
            .map(|item| match item {
                MenuItem::Standard(i) => i.label.as_str(),
                MenuItem::SubMenu(i) => i.label.as_str(),
                MenuItem::Separator => "---",
                MenuItem::Checkmark(_) | MenuItem::RadioGroup(_) => unreachable!(),
            })
            .collect()
    }

    /// The "Lock" (`0`) or "Unlock" (`1`) entry of the `database`th submenu.
    fn submenu_entry(
        menu: &[MenuItem<TrayItem>],
        database: usize,
        entry: usize,
    ) -> &StandardItem<TrayItem> {
        let MenuItem::SubMenu(submenu) = &menu[database] else {
            panic!("expected a submenu");
        };
        let MenuItem::Standard(item) = &submenu.submenu[entry] else {
            panic!("expected a standard item");
        };
        item
    }

    #[test]
    fn the_menu_has_the_documented_shape() {
        let databases = [locked("personal"), unlocked("work", 3)];
        let menu = build_menu(&databases, None);

        assert_eq!(
            labels(&menu),
            vec!["personal", "work", "---", "Lock all", "---", "Quit"]
        );

        let MenuItem::SubMenu(personal_sub) = &menu[0] else {
            panic!("expected a submenu");
        };
        assert_eq!(labels(&personal_sub.submenu), vec!["Lock", "Unlock"]);
        assert!(
            !submenu_entry(&menu, 0, 0).enabled,
            "personal is already locked"
        );
        assert!(
            submenu_entry(&menu, 0, 1).enabled,
            "personal is locked, so it's unlockable"
        );
        assert!(
            submenu_entry(&menu, 1, 0).enabled,
            "work is unlocked, so Lock has something to do"
        );
        assert!(
            !submenu_entry(&menu, 1, 1).enabled,
            "work is already unlocked"
        );

        let MenuItem::Standard(lock_all) = &menu[3] else {
            panic!("expected a standard item");
        };
        assert!(
            lock_all.enabled,
            "work is unlocked, so Lock all has something to do"
        );
    }

    #[test]
    fn nothing_unlocked_disables_lock_all() {
        let all_locked = [locked("personal")];
        let menu = build_menu(&all_locked, None);
        assert_eq!(
            labels(&menu),
            vec!["personal", "---", "Lock all", "---", "Quit"]
        );
        let MenuItem::Standard(lock_all) = &menu[2] else {
            panic!("expected a standard item");
        };
        assert!(!lock_all.enabled);
    }

    #[test]
    fn the_erroring_database_s_submenu_label_names_the_failure() {
        let databases = [locked("personal"), locked("work")];
        let error = ("work".to_string(), "wrong_credentials");
        let menu = build_menu(&databases, Some(&error));

        let MenuItem::SubMenu(personal_sub) = &menu[0] else {
            panic!("expected a submenu");
        };
        assert_eq!(personal_sub.label, "personal");

        let MenuItem::SubMenu(work_sub) = &menu[1] else {
            panic!("expected a submenu");
        };
        assert_eq!(work_sub.label, "work (unlock failed)");
    }

    #[test]
    fn with_no_configured_databases_the_menu_still_has_lock_all_and_quit() {
        let menu = build_menu(&[], None);
        assert_eq!(labels(&menu), vec!["Lock all", "---", "Quit"]);
    }

    #[test]
    fn tray_item_reflects_what_the_core_holds() {
        let fx = fixture(&["personal", "work"]);

        assert_eq!(ksni::Tray::icon_pixmap(&fx.item)[0].width, 22);
        assert_eq!(
            ksni::Tray::tool_tip(&fx.item).description,
            "personal: locked\nwork: locked"
        );
        assert_eq!(
            labels(&ksni::Tray::menu(&fx.item)),
            vec!["personal", "work", "---", "Lock all", "---", "Quit"]
        );
        assert_eq!(
            ksni::Tray::icon_pixmap(&fx.item)[0].data,
            fallback_icon(&[locked("personal")], false)[0].data
        );

        fx.databases
            .install_for_test("work", vec![TestEntry::new("site")]);

        assert_eq!(
            ksni::Tray::tool_tip(&fx.item).description,
            "personal: locked\nwork: unlocked (1 entries)"
        );
        assert_eq!(
            ksni::Tray::icon_pixmap(&fx.item)[0].data,
            fallback_icon(&[unlocked("work", 1)], false)[0].data
        );
        assert!(submenu_entry(&ksni::Tray::menu(&fx.item), 1, 0).enabled);
    }

    #[test]
    fn a_stored_error_reaches_tray_item_s_icon() {
        let mut fx = fixture(&[]);
        fx.item.last_error = Some(("personal".to_string(), "wrong_credentials"));

        assert_eq!(
            ksni::Tray::icon_pixmap(&fx.item)[0].data,
            fallback_icon(&[], true)[0].data
        );
    }

    /// No session bus, a missing watcher, and any future `OfflineReason`
    /// `ksni` might add must all keep the daemon alive — only a real
    /// "Quit" from the menu may end it.
    #[test]
    fn a_missing_tray_host_never_shuts_the_service_down() {
        let fx = fixture(&[]);

        assert!(ksni::Tray::watcher_offline(&fx.item, OfflineReason::No));
        assert!(ksni::Tray::watcher_offline(
            &fx.item,
            OfflineReason::Error(ksni::Error::WontShow)
        ));
        assert!(ksni::Tray::watcher_offline(
            &fx.item,
            OfflineReason::Error(ksni::Error::Watcher(zbus::fdo::Error::ServiceUnknown(
                "The name org.kde.StatusNotifierWatcher was not provided by any .service files"
                    .to_string()
            )))
        ));
    }

    #[test]
    fn the_menu_locks_one_database_or_all_and_clears_the_error() {
        let mut fx = fixture(&["personal", "work"]);
        for name in ["personal", "work"] {
            fx.databases.install_for_test(name, vec![]);
        }
        fx.item.last_error = Some(("work".to_string(), "wrong_credentials"));

        let menu = ksni::Tray::menu(&fx.item);
        (submenu_entry(&menu, 0, 0).activate)(&mut fx.item);

        let state: Vec<bool> = fx
            .databases
            .snapshot()
            .iter()
            .map(Snapshot::is_locked)
            .collect();
        assert_eq!(state, [true, false]);
        assert_eq!(fx.item.last_error, None);

        fx.item.last_error = Some(("work".to_string(), "wrong_credentials"));
        let menu = ksni::Tray::menu(&fx.item);
        let MenuItem::Standard(lock_all) = &menu[3] else {
            panic!("expected a standard item");
        };
        (lock_all.activate)(&mut fx.item);

        assert!(fx.databases.snapshot().iter().all(Snapshot::is_locked));
        assert_eq!(fx.item.last_error, None);
    }

    /// `ksni` runs a menu callback holding the item's lock, and
    /// `Handle::update` waits for that same lock. This is the item behind
    /// such a lock, the real core with the observer registered, and the
    /// loop's refresh taking the lock as `update` does: the menu's "Lock"
    /// returns, and only then is the refresh able to run.
    #[test]
    fn a_menu_lock_with_the_observer_registered_does_not_deadlock() {
        let fx = fixture(&["personal"]);
        fx.databases
            .install_for_test("personal", vec![TestEntry::new("site")]);
        while fx.wake.try_recv().is_ok() {}
        let Fixture {
            item,
            databases,
            wake,
        } = fx;
        let service = Arc::new(Mutex::new(item));
        let events = Arc::new(Mutex::new(Vec::new()));

        let (done, finished) = mpsc::channel();
        let menu_thread = {
            let (service, events, databases) = (
                Arc::clone(&service),
                Arc::clone(&events),
                Arc::clone(&databases),
            );
            thread::spawn(move || {
                let mut item = service.lock().unwrap();
                let menu = build_menu(&databases.snapshot(), None);
                (submenu_entry(&menu, 0, 0).activate)(&mut item);
                events.lock().unwrap().push("lock returned");
            })
        };
        let loop_thread = {
            let (service, events) = (Arc::clone(&service), Arc::clone(&events));
            thread::spawn(move || {
                refresh_when_told(&wake, || {
                    drop(service.lock().unwrap());
                    events.lock().unwrap().push("refreshed");
                    false
                });
                done.send(()).expect("the test is waiting");
            })
        };

        finished
            .recv_timeout(Duration::from_secs(10))
            .expect("the menu's Lock and the refresh both finish");
        menu_thread.join().expect("menu thread");
        loop_thread.join().expect("loop thread");
        assert_eq!(*events.lock().unwrap(), ["lock returned", "refreshed"]);
        assert!(databases.snapshot()[0].is_locked());
    }
}
