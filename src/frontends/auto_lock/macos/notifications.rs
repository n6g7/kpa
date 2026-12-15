//! The notifications that say the screen locked or the user left: the
//! `com.apple.screenIsLocked` and `com.apple.screenIsUnlocked`
//! distributed notifications, and the workspace's session notifications.
//! AppKit delivers them on the main thread, from its event loop.
//!
//! The distributed ones are asked for with immediate delivery: AppKit holds
//! them back from a program that isn't the active one, and an accessory
//! program rarely is.

use std::sync::Arc;

use objc2::rc::Retained;
use objc2::runtime::AnyObject;
use objc2::{DefinedClass, MainThreadMarker, MainThreadOnly, define_class, msg_send, sel};
use objc2_app_kit::{
    NSWorkspace, NSWorkspaceSessionDidBecomeActiveNotification,
    NSWorkspaceSessionDidResignActiveNotification,
};
use objc2_foundation::{
    NSDistributedNotificationCenter, NSNotification, NSNotificationSuspensionBehavior, NSObject,
    NSString,
};

use super::watch::Watch;

define_class!(
    /// An Objective-C class, declared from Rust, whose one instance receives
    /// the notifications. A notification center delivers by calling a
    /// method, named by a selector, on an object that signed up for it, so
    /// kpa needs an object with such methods: this macro makes the class
    /// and registers each method below with the Objective-C runtime. Each
    /// method hands what the notification means to the [`Watch`].
    #[unsafe(super(NSObject))]
    #[thread_kind = MainThreadOnly]
    #[name = "KpaLockObserver"]
    #[ivars = Arc<Watch>]
    struct Observer;

    impl Observer {
        #[unsafe(method(screenLocked:))]
        fn screen_locked(&self, _notification: &NSNotification) {
            self.ivars().screen_locked();
        }

        #[unsafe(method(screenUnlocked:))]
        fn screen_unlocked(&self, _notification: &NSNotification) {
            self.ivars().refresh();
        }

        #[unsafe(method(sessionResigned:))]
        fn session_resigned(&self, _notification: &NSNotification) {
            self.ivars().session_resigned();
        }

        #[unsafe(method(sessionBecameActive:))]
        fn session_became_active(&self, _notification: &NSNotification) {
            self.ivars().refresh();
        }
    }
);

impl Observer {
    fn new(mtm: MainThreadMarker, watch: Arc<Watch>) -> Retained<Observer> {
        let this = mtm.alloc::<Observer>().set_ivars(watch);
        // SAFETY: `NSObject`'s `init`.
        unsafe { msg_send![super(this), init] }
    }
}

/// Starts delivering the notifications to `watch`, for the life of the
/// process.
pub(super) fn observe(mtm: MainThreadMarker, watch: Arc<Watch>) {
    let observer = Observer::new(mtm, watch);
    let distributed = NSDistributedNotificationCenter::defaultCenter();
    for (name, selector) in [
        ("com.apple.screenIsLocked", sel!(screenLocked:)),
        ("com.apple.screenIsUnlocked", sel!(screenUnlocked:)),
    ] {
        let name = NSString::from_str(name);
        // SAFETY: `observer` answers each selector with one notification
        // argument, and the center only keeps an unretained pointer to it,
        // which the leak below keeps valid.
        unsafe {
            distributed.addObserver_selector_name_object_suspensionBehavior(
                &observer,
                selector,
                Some(&name),
                None,
                NSNotificationSuspensionBehavior::DeliverImmediately,
            );
        }
    }
    let workspace = NSWorkspace::sharedWorkspace().notificationCenter();
    // SAFETY: the notification names are AppKit's, and `observer` answers
    // each selector with one notification argument.
    unsafe {
        workspace.addObserver_selector_name_object(
            &observer,
            sel!(sessionResigned:),
            Some(NSWorkspaceSessionDidResignActiveNotification),
            None::<&AnyObject>,
        );
        workspace.addObserver_selector_name_object(
            &observer,
            sel!(sessionBecameActive:),
            Some(NSWorkspaceSessionDidBecomeActiveNotification),
            None::<&AnyObject>,
        );
    }
    // The centers don't retain their observers.
    std::mem::forget(observer);
}
