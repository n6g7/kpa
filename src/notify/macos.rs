//! macOS: the user notification center (`UNUserNotificationCenter`), posting
//! as kpa itself.
//!
//! The center works only for a process whose main bundle has a bundle
//! identifier, and raises for one without. kpa started as a bare binary has
//! none, so the identifier is checked first, and with none every post fails
//! with an error that says so (the worker logs it once). The user's
//! permission is asked for (alert only) at the first post, not at start, and
//! belongs to the bundle identifier, so it outlives a rebuild. A
//! notification's identifier is `kpa-<start of the run>-<n>`, so a restart
//! replaces none. The center keeps a delivered notification until the user
//! dismisses it, so a withdrawal removes every delivered notification of
//! kpa's, whichever run posted it.

use std::sync::mpsc;
use std::time::Duration;

use block2::{DynBlock, RcBlock};
use objc2::rc::Retained;
use objc2::runtime::ProtocolObject;
use objc2::{AllocAnyThread, define_class, msg_send};
use objc2_foundation::{NSBundle, NSError, NSObject, NSObjectProtocol, NSString};
use objc2_user_notifications::{
    UNAuthorizationOptions, UNMutableNotificationContent, UNNotification,
    UNNotificationPresentationOptions, UNNotificationRequest, UNUserNotificationCenter,
    UNUserNotificationCenterDelegate,
};

use super::backend::{Decide, PostError, Verdict};

/// How long a post waits for the user to answer the permission question, or
/// for the center to take a notification.
const ANSWER_TIMEOUT: Duration = Duration::from_secs(300);

define_class!(
    /// The center's delegate. Without one the center shows no banner while kpa
    /// counts as the app in front, as it does with its menu or a Touch ID
    /// sheet up: this one asks for the banner and the list in every case.
    #[unsafe(super(NSObject))]
    #[name = "KpaNotificationDelegate"]
    struct Delegate;

    unsafe impl NSObjectProtocol for Delegate {}

    unsafe impl UNUserNotificationCenterDelegate for Delegate {
        #[unsafe(method(userNotificationCenter:willPresentNotification:withCompletionHandler:))]
        fn will_present(
            &self,
            _center: &UNUserNotificationCenter,
            _notification: &UNNotification,
            handler: &DynBlock<dyn Fn(UNNotificationPresentationOptions)>,
        ) {
            handler
                .call((UNNotificationPresentationOptions::Banner
                    | UNNotificationPresentationOptions::List,));
        }
    }
);

impl Delegate {
    fn new() -> Retained<Delegate> {
        let this = Delegate::alloc().set_ivars(());
        // SAFETY: `init` of the superclass, on an object of this class.
        unsafe { msg_send![super(this), init] }
    }
}

pub(super) struct Native {
    /// Whether the center has its delegate.
    delegated: bool,
    /// Whether the user has allowed alerts. Asked again at each post until
    /// they have: the question is shown to them once only.
    allowed: bool,
    next: u64,
    /// When this process began posting, in seconds since the epoch.
    run: u64,
}

impl Native {
    pub(super) fn new() -> Native {
        Native {
            delegated: false,
            allowed: false,
            next: 0,
            run: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |since| since.as_secs()),
        }
    }
}

/// Whether the process is in an app bundle, which the center needs.
fn bundled() -> bool {
    NSBundle::mainBundle().bundleIdentifier().is_some()
}

fn describe(error: *mut NSError) -> String {
    // SAFETY: the center passes either null or an error that lives for the
    // length of the call.
    match unsafe { error.as_ref() } {
        Some(error) => error.localizedDescription().to_string(),
        None => "no reason given".to_string(),
    }
}

impl Native {
    /// The identifier of post number `n`: a notification with the identifier
    /// of one delivered replaces it, so it carries the run's start too.
    fn identifier(&self, n: u64) -> String {
        format!("kpa-{}-{n}", self.run)
    }

    /// Gives the center its delegate, once. The center holds its delegate
    /// weakly, so this one is kept for the life of the process: it has no
    /// state, and leaking it keeps `Native` free of an Objective-C object,
    /// which isn't `Send`.
    fn delegate(&mut self, center: &UNUserNotificationCenter) {
        if self.delegated {
            return;
        }
        let delegate = Delegate::new();
        center.setDelegate(Some(ProtocolObject::from_ref(&*delegate)));
        std::mem::forget(delegate);
        self.delegated = true;
    }

    /// Asks for permission to show alerts, if not given yet.
    fn authorise(&mut self, center: &UNUserNotificationCenter) -> Result<(), PostError> {
        if self.allowed {
            return Ok(());
        }
        let (answer, answered) = mpsc::channel();
        let block = RcBlock::new(move |granted: objc2::runtime::Bool, error: *mut NSError| {
            let result = if granted.as_bool() {
                Ok(())
            } else {
                Err(describe(error))
            };
            let _ = answer.send(result);
        });
        center.requestAuthorizationWithOptions_completionHandler(
            UNAuthorizationOptions::Alert,
            &block,
        );
        match answered.recv_timeout(ANSWER_TIMEOUT) {
            Ok(Ok(())) => {
                self.allowed = true;
                Ok(())
            }
            Ok(Err(reason)) => Err(PostError(format!(
                "notifications are not allowed for kpa ({reason})"
            ))),
            Err(_) => Err(PostError(
                "the notification permission question went unanswered".to_string(),
            )),
        }
    }
}

impl super::Backend for Native {
    fn post(&mut self, headline: &str, decide: Decide<'_>) -> Result<(), PostError> {
        if !bundled() {
            return Err(PostError(
                "kpa is not running from an app bundle, which macOS needs to show notifications"
                    .to_string(),
            ));
        }
        let center = UNUserNotificationCenter::currentNotificationCenter();
        self.delegate(&center);
        self.authorise(&center)?;

        // After the permission question, which can wait for the user: the
        // detail is whatever may be shown now.
        let Verdict::Post { detail } = decide() else {
            return Ok(());
        };
        let content = UNMutableNotificationContent::new();
        content.setTitle(&NSString::from_str(headline));
        content.setBody(&NSString::from_str(&detail));
        let identifier = NSString::from_str(&self.identifier(self.next));
        self.next += 1;
        let request: Retained<UNNotificationRequest> =
            UNNotificationRequest::requestWithIdentifier_content_trigger(
                &identifier,
                &content,
                None,
            );

        let (answer, answered) = mpsc::channel();
        let block = RcBlock::new(move |error: *mut NSError| {
            let result = if error.is_null() {
                Ok(())
            } else {
                Err(describe(error))
            };
            let _ = answer.send(result);
        });
        center.addNotificationRequest_withCompletionHandler(&request, Some(&block));
        match answered.recv_timeout(ANSWER_TIMEOUT) {
            Ok(Ok(())) => Ok(()),
            Ok(Err(reason)) => Err(PostError(format!("the notification center: {reason}"))),
            Err(_) => Err(PostError(
                "the notification center didn't answer".to_string(),
            )),
        }
    }

    fn withdraw_all(&mut self) {
        if !bundled() {
            return;
        }
        // The center is kpa's own and keeps a notification until the user
        // dismisses it, so this takes an earlier run's too.
        UNUserNotificationCenter::currentNotificationCenter().removeAllDeliveredNotifications();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::notify::Backend;

    /// The test binary is no app bundle: a post is an error that says so,
    /// and nothing reaches the center (which would raise).
    #[test]
    fn an_unbundled_process_posts_nothing_and_says_why() {
        let mut native = Native::new();
        let err = native
            .post("kpa: secret copied", &mut || Verdict::Post {
                detail: String::new(),
            })
            .unwrap_err();
        assert!(err.0.contains("app bundle"), "{err}");
        native.withdraw_all();
    }

    #[test]
    fn identifiers_are_kpas_own_and_differ_per_post() {
        let native = Native::new();
        assert!(native.identifier(7).starts_with("kpa-"));
        assert_ne!(native.identifier(0), native.identifier(1));
    }
}
