use std::sync::Arc;

use kpa_core::databases::testing::TestEntry;
use kpa_core::lock_cause::LockCause;

use super::*;
use crate::fixtures::database_bytes;
use crate::frontends::fill::form::{FormField, HtmlAttribute};
use crate::requesters::listed_certificates;
use crate::settings::Database;
use crate::source::testing::FakeDocuments;

const SEED: &str = "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&digits=6";

struct Fx {
    session: Arc<Session>,
    fill: Arc<Fill>,
    _dir: tempfile::TempDir,
}

/// `personal` and `work`, both serving logins, and `notes`, which doesn't.
/// `personal` is unlocked and holds `entries`; the others are locked.
fn fx(entries: Vec<TestEntry>) -> Fx {
    let dir = tempfile::tempdir().unwrap();
    let documents = Arc::new(FakeDocuments::default());
    for name in ["personal", "work", "notes"] {
        documents.put(
            &format!("content://docs/{name}"),
            &database_bytes(name, None),
        );
    }
    let session = Session::new(dir.path(), documents);
    for (name, logins) in [("personal", true), ("work", true), ("notes", false)] {
        session
            .change(|s| {
                s.add(Database {
                    name: name.into(),
                    document: format!("content://docs/{name}"),
                    keyfile: None,
                    serves_logins: logins,
                    serves_passkeys: false,
                })
            })
            .unwrap();
    }
    session.databases().install_for_test("personal", entries);
    let fill = Fill::new(Arc::clone(&session));
    Fx {
        session,
        fill,
        _dir: dir,
    }
}

fn site(title: &str, url: &str) -> TestEntry {
    TestEntry::new(title)
        .field("URL", url)
        .field("UserName", "alice")
        .field("Password", "hunter2")
}

fn attributes(pairs: &[(&str, &str)]) -> Vec<HtmlAttribute> {
    pairs
        .iter()
        .map(|(name, value)| HtmlAttribute {
            name: name.to_string(),
            value: value.to_string(),
        })
        .collect()
}

/// A login form as an app with autofill hints has: ids 1, 2 and 3 for the
/// username, password and one-time code fields.
fn app_form(package: &str) -> FlatForm {
    let field = |autofill_id: u32, hint: &str| FormField {
        autofill_id,
        hints: vec![hint.to_string()],
        ..FormField::default()
    };
    FlatForm {
        package_name: package.into(),
        web_scheme: Some("https".into()),
        web_domain: Some("example.com".into()),
        fields: vec![
            field(1, "username"),
            field(2, "password"),
            field(3, "smsOTPCode"),
        ],
    }
}

/// A login page in Chrome, with the ids 1 and 2.
fn chrome_form(scheme: &str, domain: &str) -> FlatForm {
    let field = |autofill_id: u32, autocomplete: &str, kind: &str| FormField {
        autofill_id,
        hints: vec![autocomplete.to_string()],
        attributes: attributes(&[("type", kind), ("visibility", "visible")]),
        ..FormField::default()
    };
    FlatForm {
        package_name: "com.android.chrome".into(),
        web_scheme: Some(scheme.into()),
        web_domain: Some(domain.into()),
        fields: vec![
            field(1, "username", "text"),
            field(2, "current-password", "password"),
        ],
    }
}

fn chrome(fx: &Fx, scheme: &str, domain: &str) -> Option<Offer> {
    fx.fill.respond(
        chrome_form(scheme, domain),
        listed_certificates("com.android.chrome"),
    )
}

fn titles(offer: &Offer) -> Vec<&str> {
    offer.matches.iter().map(|m| m.title.as_str()).collect()
}

#[test]
fn a_listed_browser_is_offered_the_entries_that_match_its_page() {
    let fx = fx(vec![
        site("zed", "example.com"),
        site("Alpha", "https://login.example.com"),
        site("other", "example.org"),
        site("an http entry", "http://example.com"),
    ]);

    let offer = chrome(&fx, "https", "login.example.com").unwrap();

    // The page's own host before a parent domain, then by title.
    assert_eq!(titles(&offer), ["Alpha", "an http entry", "zed"]);
    assert_eq!(offer.fields.username, Some(1));
    assert_eq!(offer.fields.password, Some(2));
    assert_eq!(offer.locked, ["work"]);
}

#[test]
fn an_app_is_offered_the_entries_that_name_its_package() {
    let fx = fx(vec![
        TestEntry::new("kp2a")
            .field("URL", "androidapp://com.example.app")
            .field("Password", "a"),
        TestEntry::new("kpdx")
            .field("AndroidApp", "com.example.app")
            .field("Password", "b"),
        TestEntry::new("other app")
            .field("URL", "androidapp://com.example.other")
            .field("Password", "c"),
        site("a web entry", "example.com"),
    ]);

    let offer = fx
        .fill
        .respond(app_form("com.example.app"), vec![])
        .unwrap();

    assert_eq!(titles(&offer), ["kp2a", "kpdx"]);
}

/// An app can put any domain in its form; only a listed browser's word for
/// it counts.
#[test]
fn an_app_that_names_a_domain_is_offered_nothing_for_it() {
    let fx = fx(vec![site("bank", "bank.example")]);
    let mut form = app_form("com.evil.app");
    form.web_domain = Some("bank.example".into());

    let offer = fx.fill.respond(form.clone(), vec![]).unwrap();
    assert!(offer.matches.is_empty());
    // The browser's package without its certificate is an app too.
    form.package_name = "com.android.chrome".into();
    assert!(
        fx.fill
            .respond(form, vec![vec![7; 32]])
            .unwrap()
            .matches
            .is_empty()
    );
}

#[test]
fn an_entry_with_nothing_for_the_forms_fields_is_not_offered() {
    let fx = fx(vec![
        TestEntry::new("code only")
            .field("URL", "example.com")
            .field("otp", SEED),
        site("login", "example.com"),
    ]);

    // The form has a username and a password field, and no code field.
    let offer = chrome(&fx, "https", "example.com").unwrap();

    assert_eq!(titles(&offer), ["login"]);
}

#[test]
fn a_form_with_no_field_or_no_requester_or_no_database_gets_no_offer() {
    let fx = fx(vec![site("a", "example.com")]);
    let mut none = chrome_form("https", "example.com");
    none.fields.clear();
    assert!(
        fx.fill
            .respond(none, listed_certificates("com.android.chrome"))
            .is_none()
    );
    // A browser with no page.
    let mut nowhere = chrome_form("https", "example.com");
    nowhere.web_domain = None;
    assert!(
        fx.fill
            .respond(nowhere, listed_certificates("com.android.chrome"))
            .is_none()
    );
    // No database serves logins.
    let fx_none = fx_without_logins();
    assert!(chrome(&fx_none, "https", "example.com").is_none());
}

fn fx_without_logins() -> Fx {
    let fx = fx(vec![]);
    for name in ["personal", "work"] {
        fx.session
            .change(|s| {
                s.change(name, |d| {
                    d.serves_logins = false;
                    Ok(())
                })
            })
            .unwrap();
    }
    fx
}

#[test]
fn a_database_that_does_not_serve_logins_is_neither_listed_nor_offered() {
    let fx = fx(vec![]);
    let offer = chrome(&fx, "https", "example.com").unwrap();
    assert_eq!(offer.locked, ["work"]);
    assert!(!offer.locked.contains(&"notes".to_string()));
}

#[test]
fn the_values_are_those_of_the_fields_the_form_has() {
    let fx = fx(vec![
        site("a", "example.com")
            .field("otp", SEED)
            .field("Notes", "private"),
    ]);
    let offer = chrome(&fx, "https", "example.com").unwrap();
    let uuid = offer.matches[0].entry.clone();

    let values = fx
        .fill
        .answer(offer.request, "personal".into(), uuid, false)
        .unwrap();

    // The form has no code field: the code isn't read, and the notes never are.
    assert_eq!(
        values,
        [
            FilledField {
                autofill_id: 1,
                value: "alice".into()
            },
            FilledField {
                autofill_id: 2,
                value: "hunter2".into()
            },
        ]
    );
}

#[test]
fn a_code_field_gets_the_code_of_the_moment() {
    let fx = fx(vec![
        site("a", "com.example.app")
            .field("otp", SEED)
            .field("AndroidApp", "com.example.app"),
    ]);
    let offer = fx
        .fill
        .respond(app_form("com.example.app"), vec![])
        .unwrap();
    let values = fx
        .fill
        .answer(
            offer.request,
            "personal".into(),
            offer.matches[0].entry.clone(),
            false,
        )
        .unwrap();
    let code = values
        .iter()
        .find(|v| v.autofill_id == 3)
        .expect("the code field");
    assert_eq!(code.value.len(), 6);
    assert!(code.value.chars().all(|c| c.is_ascii_digit()));
}

#[test]
fn an_entry_that_no_longer_matches_is_refused_unless_it_was_found_by_search() {
    let fx = fx(vec![site("elsewhere", "example.org")]);
    let offer = chrome(&fx, "https", "example.com").unwrap();
    assert!(offer.matches.is_empty());
    let found = fx.fill.search(offer.request, String::new());
    assert_eq!(titles_of(&found), ["elsewhere"]);
    let uuid = found[0].entry.clone();

    assert_eq!(
        fx.fill
            .answer(offer.request, "personal".into(), uuid.clone(), false),
        Err(FillError::NotFound)
    );
    let values = fx
        .fill
        .answer(offer.request, "personal".into(), uuid, true)
        .unwrap();
    assert_eq!(values.len(), 2);
}

fn titles_of(found: &[Suggestion]) -> Vec<&str> {
    found.iter().map(|s| s.title.as_str()).collect()
}

#[test]
fn search_finds_the_words_and_skips_what_a_fill_could_not_use() {
    let fx = fx(vec![
        site("Github", "github.com"),
        site("Bank", "bank.example"),
        TestEntry::new("notes only").field("Notes", "x"),
        site("in the bin", "bin.example").in_recycle_bin(),
        site("hidden", "h.example").hidden_from_browsers(),
    ]);
    let offer = chrome(&fx, "https", "example.com").unwrap();

    assert_eq!(
        titles_of(&fx.fill.search(offer.request, "".into())),
        ["Bank", "Github"]
    );
    assert_eq!(
        titles_of(&fx.fill.search(offer.request, "git".into())),
        ["Github"]
    );
    assert_eq!(
        titles_of(&fx.fill.search(offer.request, "bank.example ALICE".into())),
        ["Bank"]
    );
    assert!(fx.fill.search(offer.request, "zzz".into()).is_empty());
    assert!(fx.fill.search(9999, "".into()).is_empty());
}

#[test]
fn a_locked_database_gives_no_values_and_an_unlock_adds_its_entries() {
    let fx = fx(vec![]);
    let offer = chrome(&fx, "https", "example.com").unwrap();
    assert_eq!(offer.locked, ["work"]);
    let uuid = uuid::Uuid::new_v4().to_string();
    assert_eq!(
        fx.fill.answer(offer.request, "work".into(), uuid, false),
        Err(FillError::Unavailable)
    );

    fx.session
        .databases()
        .install_for_test("work", vec![site("at work", "example.com")]);
    let again = fx.fill.offer(offer.request).unwrap();
    assert_eq!(titles(&again), ["at work"]);
    assert!(again.locked.is_empty());
}

#[test]
fn a_lock_between_the_offer_and_the_pick_gives_no_values() {
    let fx = fx(vec![site("a", "example.com")]);
    let offer = chrome(&fx, "https", "example.com").unwrap();
    let uuid = offer.matches[0].entry.clone();

    fx.session.databases().lock_all(LockCause::UserRequest);

    assert_eq!(
        fx.fill
            .answer(offer.request, "personal".into(), uuid, false),
        Err(FillError::Unavailable)
    );
}

#[test]
fn a_request_that_is_gone_or_an_entry_that_is_none_is_refused() {
    let fx = fx(vec![site("a", "example.com")]);
    let offer = chrome(&fx, "https", "example.com").unwrap();
    let uuid = offer.matches[0].entry.clone();
    assert_eq!(
        fx.fill.answer(0, "personal".into(), uuid.clone(), false),
        Err(FillError::Gone)
    );
    assert!(fx.fill.offer(0).is_none());
    assert_eq!(
        fx.fill
            .answer(offer.request, "personal".into(), "not a uuid".into(), false),
        Err(FillError::NotFound)
    );
    assert_eq!(
        fx.fill
            .answer(offer.request, "nope".into(), uuid.clone(), false),
        Err(FillError::Unavailable)
    );
    // A database that serves no logins gives nothing, though it has the entry.
    assert_eq!(
        fx.fill.answer(offer.request, "notes".into(), uuid, false),
        Err(FillError::Unavailable)
    );
}

#[test]
fn only_the_last_requests_are_held() {
    let fx = fx(vec![site("a", "example.com")]);
    let first = chrome(&fx, "https", "example.com").unwrap().request;
    for _ in 0..MAX_HELD {
        chrome(&fx, "https", "example.com").unwrap();
    }
    assert!(fx.fill.offer(first).is_none());
}

#[test]
fn what_an_entry_says_of_itself_is_escaped_and_cut() {
    let fx = fx(vec![
        site("evil\nTitle\u{202E}", "example.com").field("UserName", &"u".repeat(200)),
        TestEntry::new("no title shown")
            .protected_field("Title", "secret title")
            .field("URL", "example.com")
            .field("Password", "x"),
    ]);
    let offer = chrome(&fx, "https", "example.com").unwrap();
    let evil = offer
        .matches
        .iter()
        .find(|m| m.title.starts_with("evil"))
        .unwrap();
    assert_eq!(evil.title, "evil\u{FFFD}Title\u{FFFD}");
    assert!(evil.username.chars().count() <= 49);
    // A title the user marked protected is not shown.
    assert!(
        offer
            .matches
            .iter()
            .any(|m| m.title == "(no title)" && m.username.is_empty())
    );
    assert!(offer.matches.iter().all(|m| !m.title.contains("secret")));
}

/// The system reports a page's scheme and host, never its port, so a URL that
/// names no port matches the page whatever its real port is, and a URL that
/// names one matches no page; `Search kpa` still finds it.
#[test]
fn an_entry_url_that_names_a_port_matches_no_page_but_search_finds_it() {
    let fx = fx(vec![
        site("plain", "http://localhost"),
        site("dev server", "http://localhost:8731"),
    ]);

    let offer = chrome(&fx, "http", "localhost").unwrap();

    assert_eq!(titles(&offer), ["plain"]);
    let found = fx.fill.search(offer.request, String::new());
    assert_eq!(titles_of(&found), ["dev server", "plain"]);
}

/// The system keeps suggestions past kpa's process: a request number from
/// another process must not name a request of this one.
#[test]
fn a_request_number_of_another_process_is_gone() {
    let (a, b) = (
        fx(vec![site("a", "example.com")]),
        fx(vec![site("a", "example.com")]),
    );

    let from_a = chrome(&a, "https", "example.com").unwrap().request;
    let from_b = chrome(&b, "https", "example.com").unwrap().request;

    assert_ne!(from_a, from_b);
    assert!(b.fill.offer(from_a).is_none());
}
