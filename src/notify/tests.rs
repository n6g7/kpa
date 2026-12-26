use std::time::{Duration, Instant};

use super::*;
use crate::display_session::{self, DisplaySession, DisplayWriter};

fn screen(locked: bool) -> (DisplayWriter, DisplayHandle) {
    let (writer, handle) = display_session::channel();
    writer.set(DisplaySession::new("1", locked, true));
    (writer, handle)
}

fn notice(kind: Kind) -> Notice {
    Notice {
        kind,
        headline: "kpa: SSH key used".to_string(),
        detail: "Signed with key \"github\"".to_string(),
        approval: Approval::NotAsked,
    }
}

fn notifier(settings: Settings) -> (Notifier, ShownHandle, DisplayWriter) {
    let (backend, shown) = Recorder::new();
    let (writer, handle) = screen(false);
    (
        Notifier::new(settings, Box::new(backend), handle),
        shown,
        writer,
    )
}

#[test]
fn every_kind_is_on_by_default() {
    let (notifier, shown, _) = notifier(Settings::default());
    for kind in [Kind::Ssh, Kind::Passkey, Kind::Fill, Kind::Copy] {
        notifier.notice(notice(kind));
    }
    notifier.settle();
    assert_eq!(shown.lock().unwrap().len(), 4);
}

#[test]
fn no_kinds_posts_nothing() {
    let settings = Settings {
        kinds: Vec::new(),
        ..Settings::default()
    };
    let (notifier, shown, _) = notifier(settings);
    notifier.notice(notice(Kind::Ssh));
    notifier.settle();
    assert!(shown.lock().unwrap().is_empty());
}

#[test]
fn only_the_listed_kinds_post() {
    let settings = Settings {
        kinds: vec![Kind::Copy],
        ..Settings::default()
    };
    let (notifier, shown, _) = notifier(settings);
    notifier.notice(notice(Kind::Ssh));
    notifier.notice(notice(Kind::Copy));
    notifier.settle();
    assert_eq!(shown.lock().unwrap().len(), 1);
}

#[test]
fn a_use_just_approved_posts_only_when_always() {
    let approved = Notice {
        approval: Approval::Asked,
        ..notice(Kind::Ssh)
    };
    let (unasked, shown, _) = notifier(Settings::default());
    unasked.notice(approved.clone());
    unasked.settle();
    assert!(shown.lock().unwrap().is_empty());

    let always = Settings {
        when: When::Always,
        ..Settings::default()
    };
    let (always, shown, _) = notifier(always);
    always.notice(approved);
    always.settle();
    assert_eq!(shown.lock().unwrap().len(), 1);
}

#[test]
fn past_the_cap_a_use_is_not_posted() {
    let (notifier, shown, _) = notifier(Settings::default());
    for _ in 0..10 {
        notifier.notice(notice(Kind::Copy));
    }
    notifier.settle();
    assert_eq!(shown.lock().unwrap().len(), limit::MAX_PER_MINUTE);
}

#[test]
fn a_locked_screen_gets_the_headline_alone() {
    let (backend, shown) = Recorder::new();
    let (_writer, handle) = screen(true);
    let notifier = Notifier::new(Settings::default(), Box::new(backend), handle);
    notifier.notice(notice(Kind::Ssh));
    notifier.settle();
    let shown = shown.lock().unwrap();
    assert_eq!(shown[0].headline, "kpa: SSH key used");
    assert_eq!(shown[0].detail, "");
}

#[test]
fn a_screen_that_locks_before_the_post_gets_the_headline_alone() {
    let (backend, shown) = Recorder::new();
    let (writer, handle) = screen(false);
    // The first post holds the worker while the screen locks.
    let notifier = Notifier::new(
        Settings::default(),
        Box::new(backend.slow(Duration::from_millis(300))),
        handle,
    );
    notifier.notice(notice(Kind::Ssh));
    notifier.notice(notice(Kind::Ssh));
    writer.set(DisplaySession::new("1", true, true));
    notifier.settle();
    let shown = shown.lock().unwrap();
    assert_eq!(shown.len(), 2);
    assert_eq!(shown[1].detail, "");
}

#[test]
fn withdrawing_takes_down_what_was_shown() {
    let (notifier, shown, _) = notifier(Settings::default());
    notifier.notice(notice(Kind::Ssh));
    notifier.notice(notice(Kind::Copy));
    notifier.withdraw_shown();
    notifier.notice(notice(Kind::Fill));
    notifier.settle();
    let shown = shown.lock().unwrap();
    assert_eq!(
        shown.iter().map(|one| one.withdrawn).collect::<Vec<_>>(),
        [true, true, false]
    );
}

#[test]
fn hostile_text_is_escaped_to_one_line() {
    let (notifier, shown, _) = notifier(Settings::default());
    notifier.notice(Notice {
        headline: "head\nline\u{202e}".to_string(),
        detail: "a\tb\nc\u{200b}d".to_string(),
        ..notice(Kind::Fill)
    });
    notifier.settle();
    let shown = shown.lock().unwrap();
    for text in [&shown[0].headline, &shown[0].detail] {
        assert!(
            !text.contains(['\n', '\t', '\u{202e}', '\u{200b}']),
            "{text:?}"
        );
    }
    assert_eq!(shown[0].detail, "a\\u0009b\\u000ac\\u200bd");
}

#[test]
fn a_backend_that_hangs_delays_no_use() {
    let (backend, _shown) = Recorder::new();
    let (_writer, handle) = screen(false);
    let notifier = Notifier::new(
        Settings::default(),
        Box::new(backend.slow(Duration::from_secs(2))),
        handle,
    );
    let start = Instant::now();
    for _ in 0..4 {
        notifier.notice(notice(Kind::Copy));
    }
    notifier.withdraw_shown();
    assert!(start.elapsed() < Duration::from_millis(500));
}

#[test]
fn a_backend_that_fails_leaves_the_notifier_working() {
    let (backend, shown) = Recorder::new();
    let (_writer, handle) = screen(false);
    let notifier = Notifier::new(Settings::default(), Box::new(backend.failing()), handle);
    notifier.notice(notice(Kind::Ssh));
    notifier.notice(notice(Kind::Ssh));
    notifier.withdraw_shown();
    notifier.settle();
    assert!(shown.lock().unwrap().is_empty());
}

#[test]
fn off_posts_nothing_and_never_fails() {
    let notifier = Notifier::off();
    notifier.notice(notice(Kind::Ssh));
    notifier.withdraw_shown();
    notifier.settle();
}

#[test]
fn settings_parse_from_the_config_table() {
    let settings: Settings =
        toml::from_str("kinds = [\"ssh\", \"copy\"]\nwhen = \"always\"").unwrap();
    assert_eq!(settings.kinds, [Kind::Ssh, Kind::Copy]);
    assert_eq!(settings.when, When::Always);
    let none: Settings = toml::from_str("kinds = []").unwrap();
    assert!(none.kinds.is_empty());
    assert!(toml::from_str::<Settings>("kinds = [\"paste\"]").is_err());
    assert!(toml::from_str::<Settings>("window = \"30s\"").is_err());
}

#[test]
fn a_session_that_cannot_be_read_gets_the_headline_alone() {
    let (backend, shown) = Recorder::new();
    let (_writer, handle) = display_session::channel();
    let notifier = Notifier::new(Settings::default(), Box::new(backend), handle);
    notifier.notice(notice(Kind::Ssh));
    notifier.settle();
    assert_eq!(shown.lock().unwrap()[0].detail, "");
}
