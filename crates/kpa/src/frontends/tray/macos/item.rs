//! The `NSStatusItem` and its `NSMenu`: AppKit objects, main thread only.
//! What they show is decided elsewhere ([`menu`](super::super::menu), [`lock_shape`],
//! [`status_lines`]); this file draws it and hands a click back to [`Shared`].

use std::cell::RefCell;
use std::collections::VecDeque;
use std::sync::Weak;

use objc2::rc::Retained;
use objc2::{
    AnyThread, DefinedClass, MainThreadMarker, MainThreadOnly, define_class, msg_send, sel,
};
use objc2_app_kit::{
    NSImage, NSMenu, NSMenuItem, NSStatusBar, NSStatusItem, NSVariableStatusItemLength, NSWorkspace,
};
use objc2_foundation::{NSData, NSObject, NSSize, NSString};

use super::super::animation::{FRAMES, Pose, at_start, plan};
use super::super::menu::{Action, Entry, Icon, menu};
use super::Shared;
use crate::frontends::tray::{LastError, LockShape, lock_shape, status_lines};
use kpa_core::databases::Snapshot;

/// The monochrome padlocks of `assets/icon/`, on the 32 px grid with the
/// tray's headroom: 32 x 36 px, 16 x 18 points at the menu bar's 2x. Black on
/// transparent, drawn as a template image so the menu bar colours it.
const LOCKED: &[u8] = include_bytes!("../../../../../../assets/icon/mono/locked-32.png");
const UNLOCKED: &[u8] = include_bytes!("../../../../../../assets/icon/mono/unlocked-32.png");
const ERROR: &[u8] = include_bytes!("../../../../../../assets/icon/mono/error-32.png");

/// The images between locked and unlocked, `assets/icon/mono/frames/`: the
/// shackle rising, then dropping. One per [`FRAMES`], in order.
const UNLOCKING: [&[u8]; FRAMES] = [
    include_bytes!("../../../../../../assets/icon/mono/frames/unlock-01-32.png"),
    include_bytes!("../../../../../../assets/icon/mono/frames/unlock-02-32.png"),
    include_bytes!("../../../../../../assets/icon/mono/frames/unlock-03-32.png"),
    include_bytes!("../../../../../../assets/icon/mono/frames/unlock-04-32.png"),
    include_bytes!("../../../../../../assets/icon/mono/frames/unlock-05-32.png"),
    include_bytes!("../../../../../../assets/icon/mono/frames/unlock-06-32.png"),
    include_bytes!("../../../../../../assets/icon/mono/frames/unlock-07-32.png"),
    include_bytes!("../../../../../../assets/icon/mono/frames/unlock-08-32.png"),
    include_bytes!("../../../../../../assets/icon/mono/frames/unlock-09-32.png"),
];
const LOCKING: [&[u8]; FRAMES] = [
    include_bytes!("../../../../../../assets/icon/mono/frames/lock-01-32.png"),
    include_bytes!("../../../../../../assets/icon/mono/frames/lock-02-32.png"),
    include_bytes!("../../../../../../assets/icon/mono/frames/lock-03-32.png"),
    include_bytes!("../../../../../../assets/icon/mono/frames/lock-04-32.png"),
    include_bytes!("../../../../../../assets/icon/mono/frames/lock-05-32.png"),
    include_bytes!("../../../../../../assets/icon/mono/frames/lock-06-32.png"),
    include_bytes!("../../../../../../assets/icon/mono/frames/lock-07-32.png"),
    include_bytes!("../../../../../../assets/icon/mono/frames/lock-08-32.png"),
    include_bytes!("../../../../../../assets/icon/mono/frames/lock-09-32.png"),
];

/// How many of the PNGs' pixels make a point: the menu bar is at 2x.
const PIXELS_PER_POINT: f64 = 2.0;

fn icon_png(pose: Pose) -> &'static [u8] {
    match pose {
        Pose::Still(LockShape::Locked) => LOCKED,
        Pose::Still(LockShape::Unlocked) => UNLOCKED,
        Pose::Still(LockShape::Error) => ERROR,
        Pose::Unlocking(i) => UNLOCKING[i],
        Pose::Locking(i) => LOCKING[i],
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
    playing: RefCell<Playing>,
}

/// What the button shows and what it still has to show on the way to the
/// icon for the latest state.
struct Playing {
    /// None until the first draw: the button has no image before it.
    shown: Option<Pose>,
    queue: VecDeque<Pose>,
    /// Counts the plans made: a timer that fires for an older one is stale.
    generation: u64,
}

impl Item {
    /// Puts the tray in the menu bar. Its clicks go to `shared`.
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
            playing: RefCell::new(Playing {
                shown: None,
                queue: VecDeque::new(),
                generation: 0,
            }),
        }
    }

    /// Draws the databases' state: the icon, the tooltip and the menu. The
    /// icon moves to the new state through the frames of `plan`, the first
    /// shown now; when more follow, returns the generation to hand
    /// [`advance`](Self::advance) a frame time later.
    pub(super) fn show(
        &self,
        databases: &[Snapshot],
        last_error: Option<&LastError>,
    ) -> Option<u64> {
        let shape = lock_shape(databases, last_error.is_some());
        let reduce_motion = NSWorkspace::sharedWorkspace().accessibilityDisplayShouldReduceMotion();
        let mut playing = self.playing.borrow_mut();
        playing.generation += 1;
        playing.queue = match playing.shown {
            Some(shown) => plan(shown, shape, reduce_motion),
            None => at_start(shape),
        }
        .into();
        let more = self.step(&mut playing);
        if let Some(button) = self.status_item.button(self.mtm) {
            let tool_tip = NSString::from_str(&status_lines(databases, last_error).join("\n"));
            button.setToolTip(Some(&tool_tip));
        }
        self.menu.removeAllItems();
        let mut actions = Vec::new();
        self.fill(&self.menu, menu(databases, last_error), &mut actions);
        *self.target.ivars().actions.borrow_mut() = actions;
        more.then_some(playing.generation)
    }

    /// Shows the next frame of the animation `generation` started; false when
    /// it is over, or a newer state replaced it.
    pub(super) fn advance(&self, generation: u64) -> bool {
        let mut playing = self.playing.borrow_mut();
        generation == playing.generation && self.step(&mut playing)
    }

    /// Shows the next queued pose. True when more are queued after it.
    fn step(&self, playing: &mut Playing) -> bool {
        if let Some(pose) = playing.queue.pop_front() {
            if let Some(button) = self.status_item.button(self.mtm) {
                button.setImage(image(pose).as_deref());
            }
            playing.shown = Some(pose);
        }
        !playing.queue.is_empty()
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

/// The padlock in `pose`, as a template image, as many points as its pixels
/// at the menu bar's 2x allow: 16 wide, and 18 high with the headroom.
fn image(pose: Pose) -> Option<Retained<NSImage>> {
    let data = NSData::with_bytes(icon_png(pose));
    let image = NSImage::initWithData(NSImage::alloc(), &data)?;
    let pixels = image.size();
    image.setSize(NSSize::new(
        pixels.width / PIXELS_PER_POINT,
        pixels.height / PIXELS_PER_POINT,
    ));
    image.setTemplate(true);
    Some(image)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_pose_has_a_png() {
        let still = |shape| icon_png(Pose::Still(shape));
        let stills = [
            still(LockShape::Locked),
            still(LockShape::Unlocked),
            still(LockShape::Error),
        ];
        let frames =
            (0..FRAMES).flat_map(|i| [icon_png(Pose::Unlocking(i)), icon_png(Pose::Locking(i))]);
        for png in stills.into_iter().chain(frames) {
            assert!(png.starts_with(b"\x89PNG\r\n\x1a\n"));
        }
        assert_ne!(stills[0], stills[1]);
        assert_ne!(stills[0], stills[2]);
        assert_ne!(stills[1], stills[2]);
    }
}
