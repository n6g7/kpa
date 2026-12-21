//! The `NSStatusItem` and its `NSMenu`: AppKit objects, main thread only.
//! What they show is decided elsewhere ([`menu`](super::super::menu), [`lock_shape`],
//! [`status_lines`]); this file draws it and hands a click back to [`Shared`].

use std::cell::RefCell;
use std::sync::Weak;

use objc2::rc::Retained;
use objc2::{
    AnyThread, DefinedClass, MainThreadMarker, MainThreadOnly, define_class, msg_send, sel,
};
use objc2_app_kit::{
    NSImage, NSMenu, NSMenuItem, NSStatusBar, NSStatusItem, NSVariableStatusItemLength,
};
use objc2_foundation::{NSData, NSObject, NSSize, NSString};

use super::super::menu::{Action, Entry, Icon, menu};
use super::Shared;
use crate::databases::Snapshot;
use crate::frontends::tray::{LastError, LockShape, lock_shape, status_lines};

/// The monochrome padlocks of `assets/icon/`, on the 32 px grid: 16 points
/// at the menu bar's 2x. Black on transparent, drawn as a template image so
/// the menu bar colours it.
const LOCKED: &[u8] = include_bytes!("../../../../assets/icon/mono/locked-32.png");
const UNLOCKED: &[u8] = include_bytes!("../../../../assets/icon/mono/unlocked-32.png");
const ERROR: &[u8] = include_bytes!("../../../../assets/icon/mono/error-32.png");

/// The icon's side, in points.
const ICON_POINTS: f64 = 16.0;

fn icon_png(shape: LockShape) -> &'static [u8] {
    match shape {
        LockShape::Locked => LOCKED,
        LockShape::Unlocked => UNLOCKED,
        LockShape::Error => ERROR,
    }
}

/// What a menu entry's `tag` and the target's [`Target::actions`] share: the
/// entry's place in the menu, in the order [`Item::fill`] adds them.
type Tag = isize;

define_class!(
    /// The object every menu entry sends its click to: AppKit calls a
    /// method named by a selector on an object, so kpa declares a class
    /// with one such method. The entry says which it is by its tag.
    #[unsafe(super(NSObject))]
    #[thread_kind = MainThreadOnly]
    #[name = "KpaMenuTarget"]
    #[ivars = TargetState]
    struct Target;

    impl Target {
        #[unsafe(method(activate:))]
        fn activate(&self, sender: &NSMenuItem) {
            let action = usize::try_from(sender.tag())
                .ok()
                .and_then(|tag| self.ivars().actions.borrow().get(tag).cloned());
            let shared = self.ivars().shared.upgrade();
            if let (Some(action), Some(shared)) = (action, shared) {
                shared.clicked(action, self.mtm());
            }
        }
    }
);

struct TargetState {
    shared: Weak<Shared>,
    /// What each entry of the menu on screen does, by tag.
    actions: RefCell<Vec<Action>>,
}

impl Target {
    fn new(mtm: MainThreadMarker, shared: Weak<Shared>) -> Retained<Target> {
        let this = mtm.alloc::<Target>().set_ivars(TargetState {
            shared,
            actions: RefCell::new(Vec::new()),
        });
        // SAFETY: `NSObject`'s `init`.
        unsafe { msg_send![super(this), init] }
    }
}

/// The item in the menu bar, with the menu it opens.
pub(super) struct Item {
    mtm: MainThreadMarker,
    status_item: Retained<NSStatusItem>,
    menu: Retained<NSMenu>,
    target: Retained<Target>,
}

impl Item {
    /// Puts a status item in the menu bar. Its clicks go to `shared`.
    pub(super) fn new(mtm: MainThreadMarker, shared: Weak<Shared>) -> Item {
        let status_item =
            NSStatusBar::systemStatusBar().statusItemWithLength(NSVariableStatusItemLength);
        // A name lets macOS keep where the user put the item, and whether
        // they hid it, across runs.
        status_item.setAutosaveName(Some(&NSString::from_str("kpa")));
        let menu = NSMenu::new(mtm);
        // Each entry is enabled or not as the model says, not as a responder
        // chain would find it.
        menu.setAutoenablesItems(false);
        status_item.setMenu(Some(&menu));
        Item {
            mtm,
            status_item,
            menu,
            target: Target::new(mtm, shared),
        }
    }

    /// Draws the databases' state: the icon, the tooltip and the menu.
    pub(super) fn show(&self, databases: &[Snapshot], last_error: Option<&LastError>) {
        if let Some(button) = self.status_item.button(self.mtm) {
            button.setImage(icon(lock_shape(databases, last_error.is_some())).as_deref());
            let tool_tip = NSString::from_str(&status_lines(databases, last_error).join("\n"));
            button.setToolTip(Some(&tool_tip));
        }
        self.menu.removeAllItems();
        let mut actions = Vec::new();
        self.fill(&self.menu, menu(databases, last_error), &mut actions);
        *self.target.ivars().actions.borrow_mut() = actions;
    }

    /// Adds `entries` to `into`, and what each does to `actions`, at the
    /// index its tag names.
    fn fill(&self, into: &NSMenu, entries: Vec<Entry>, actions: &mut Vec<Action>) {
        for entry in entries {
            match entry {
                Entry::Separator => into.addItem(&NSMenuItem::separatorItem(self.mtm)),
                Entry::Item {
                    title,
                    enabled,
                    action,
                    icon,
                } => {
                    let item = self.menu_item(&title);
                    item.setEnabled(enabled);
                    if let Some(image) = icon.and_then(symbol) {
                        item.setImage(Some(&image));
                    }
                    // SAFETY: the menu keeps only an unretained pointer to the
                    // target, which `Item` owns for as long as the menu.
                    unsafe { item.setTarget(Some(&self.target)) };
                    // SAFETY: `Target` answers `activate:` with the sender.
                    unsafe { item.setAction(Some(sel!(activate:))) };
                    item.setTag(actions.len() as Tag);
                    actions.push(action);
                    into.addItem(&item);
                }
            }
        }
    }

    fn menu_item(&self, title: &str) -> Retained<NSMenuItem> {
        // SAFETY: `NSMenuItem`'s designated initialiser, with no action and
        // no key equivalent yet.
        unsafe {
            NSMenuItem::initWithTitle_action_keyEquivalent(
                self.mtm.alloc(),
                &NSString::from_str(title),
                None,
                &NSString::new(),
            )
        }
    }
}

/// The SF Symbol for `icon`, as a template image so the menu colours it. None
/// where the system has no such symbol.
fn symbol(icon: Icon) -> Option<Retained<NSImage>> {
    let name = match icon {
        Icon::Locked | Icon::LockAll => "lock",
        Icon::Unlocked => "lock.open",
        Icon::Failed => "exclamationmark.triangle",
    };
    let image = NSImage::imageWithSystemSymbolName_accessibilityDescription(
        &NSString::from_str(name),
        None,
    )?;
    image.setTemplate(true);
    Some(image)
}

/// The padlock for `shape`, as a template image.
fn icon(shape: LockShape) -> Option<Retained<objc2_app_kit::NSImage>> {
    let data = NSData::with_bytes(icon_png(shape));
    let image = objc2_app_kit::NSImage::initWithData(objc2_app_kit::NSImage::alloc(), &data)?;
    image.setSize(NSSize::new(ICON_POINTS, ICON_POINTS));
    image.setTemplate(true);
    Some(image)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_shape_has_its_own_png() {
        let pngs = [
            icon_png(LockShape::Locked),
            icon_png(LockShape::Unlocked),
            icon_png(LockShape::Error),
        ];
        for png in pngs {
            assert!(png.starts_with(b"\x89PNG\r\n\x1a\n"));
        }
        assert_ne!(pngs[0], pngs[1]);
        assert_ne!(pngs[0], pngs[2]);
        assert_ne!(pngs[1], pngs[2]);
    }
}
