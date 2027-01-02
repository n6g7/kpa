//! IOKit's power messages: the Mac says it is about to sleep, and waits
//! until every program that registered has said it may.
//!
//! kpa registers once, for its whole life. A will-sleep message is
//! answered after everything is locked ([`Power::release`]), so that
//! the pasteboard is cleared and the agent's keys are gone before the Mac
//! sleeps: macOS holds a sleep up to 30 seconds for the answer. A sleep that
//! asks first whether it may happen is always allowed, and nothing is held
//! while the Mac is awake.
//!
//! The messages arrive on the main thread, from its run loop.

use std::ffi::c_void;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};

use objc2_core_foundation::{CFRunLoop, CFRunLoopSource, kCFRunLoopCommonModes};

use super::watch::Watch;
use kpa_core::log;

/// `kIOMessageCanSystemSleep`: the Mac asks whether it may sleep.
const CAN_SYSTEM_SLEEP: u32 = 0xe000_0270;
/// `kIOMessageSystemWillSleep`: the Mac will sleep once it is answered.
const SYSTEM_WILL_SLEEP: u32 = 0xe000_0280;
/// `kIOMessageSystemHasPoweredOn`: the Mac woke.
const SYSTEM_HAS_POWERED_ON: u32 = 0xe000_0300;

type Callback = extern "C" fn(*mut c_void, u32, u32, *mut c_void);

#[link(name = "IOKit", kind = "framework")]
unsafe extern "C" {
    fn IORegisterForSystemPower(
        refcon: *mut c_void,
        port: *mut *mut c_void,
        callback: Callback,
        notifier: *mut u32,
    ) -> u32;
    fn IONotificationPortGetRunLoopSource(port: *mut c_void) -> *mut CFRunLoopSource;
    fn IOAllowPowerChange(root_port: u32, notification: isize) -> i32;
}

/// The will-sleep messages that wait for an answer.
pub(super) struct Power {
    /// The connection to the power manager, 0 until registered.
    root_port: AtomicU32,
    /// The ids of the will-sleep messages not yet answered.
    pending: Mutex<Vec<isize>>,
}

impl Power {
    /// Answers every will-sleep message that waits: the Mac may sleep.
    pub(super) fn release(&self) {
        let pending = std::mem::take(&mut *self.pending.lock().unwrap_or_else(|e| e.into_inner()));
        for notification in pending {
            self.allow(notification);
        }
    }

    fn hold(&self, notification: isize) {
        self.pending
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(notification);
    }

    fn allow(&self, notification: isize) {
        let root_port = self.root_port.load(Ordering::Acquire);
        // SAFETY: plain call with the port the registration returned.
        let rc = unsafe { IOAllowPowerChange(root_port, notification) };
        if rc != 0 {
            log::warn(format_args!("could not answer a power message: {rc:#x}"));
        }
    }
}

/// What the callback reaches through its `refcon`.
struct Context {
    watch: Arc<Watch>,
    power: Arc<Power>,
}

/// The function IOKit calls back, from the main thread's run loop, each time
/// the power manager sends a message: `refcon` is the pointer passed to
/// `IORegisterForSystemPower` (the leaked [`Context`]), `message` says what
/// happened (can sleep, will sleep, powered on), and `argument` is the id
/// that [`IOAllowPowerChange`] answers a sleep with. It is a Rust function
/// with a body, marked `extern "C"` only so that it has the C calling
/// convention IOKit uses to call it. The `extern "C" { ... }` block above
/// is the other direction: it declares IOKit's functions for kpa to call.
extern "C" fn on_message(refcon: *mut c_void, _service: u32, message: u32, argument: *mut c_void) {
    // SAFETY: `register` leaks the context and passes it as the refcon, so
    // it lives for the whole process.
    let context = unsafe { &*refcon.cast::<Context>() };
    let notification = argument as isize;
    match message {
        CAN_SYSTEM_SLEEP => context.power.allow(notification),
        SYSTEM_WILL_SLEEP => {
            // Held before the loop hears of it, so that its answer finds it.
            context.power.hold(notification);
            if !context.watch.sleeping() {
                context.power.release();
            }
        }
        SYSTEM_HAS_POWERED_ON => context.watch.woke(),
        _ => {}
    }
}

/// Registers for the power messages, delivered on the main run loop for the
/// life of the process. `None` if macOS refuses.
pub(super) fn register(watch: Arc<Watch>) -> Option<Arc<Power>> {
    let power = Arc::new(Power {
        root_port: AtomicU32::new(0),
        pending: Mutex::new(Vec::new()),
    });
    let context = Box::into_raw(Box::new(Context {
        watch,
        power: Arc::clone(&power),
    }));
    let mut port: *mut c_void = std::ptr::null_mut();
    let mut notifier = 0u32;
    // SAFETY: the out pointers are live locals, and the context is leaked.
    let root_port =
        unsafe { IORegisterForSystemPower(context.cast(), &mut port, on_message, &mut notifier) };
    if root_port == 0 || port.is_null() {
        // SAFETY: nothing else holds the context: the registration failed.
        drop(unsafe { Box::from_raw(context) });
        return None;
    }
    power.root_port.store(root_port, Ordering::Release);
    // SAFETY: `port` is the notification port just made, which owns the
    // source it returns.
    let source = unsafe { IONotificationPortGetRunLoopSource(port).as_ref() };
    CFRunLoop::main()?.add_source(source, unsafe { kCFRunLoopCommonModes });
    Some(power)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn release_answers_every_message_that_waits_once() {
        let power = Power {
            root_port: AtomicU32::new(0),
            pending: Mutex::new(Vec::new()),
        };
        power.pending.lock().unwrap().extend([1, 2]);
        power.release();
        assert!(power.pending.lock().unwrap().is_empty());
        power.release();
    }
}
