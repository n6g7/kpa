//! The `fill` op: the values of the fields asked for, of one entry that is
//! offered for the page, or that a search found (`docs/browser.md` § 5.4
//! step 1, § 5.7, § 7.4).

use zeroize::Zeroizing;

use super::proto::{Error, Field, FillRequest, Values};
use super::{Api, unprotected};
use crate::notify::{Asking, Kind, Notice};
use crate::output::quoted;
use kpa_core::databases::{Entry, OpenError, fields};
use kpa_core::log;
use kpa_core::logins::{fillable, offered};
use kpa_core::otp;

impl Api {
    /// The values of `request.fields` of the entry, if it is still offered for
    /// the origin: the request names the origin the browser reports, and the
    /// entry is checked against it again, as `logins` checks it. An entry the
    /// request says a search found is filled whatever its URLs say; that is
    /// all it skips, and the entry must still be one that may be filled at all
    /// (not in the recycle bin, not kept out of browsers, with something to
    /// fill).
    ///
    /// Only what the request names leaves: never the notes, another field, an
    /// attachment or the seed. A field the entry lacks fails the whole fill
    /// with `field_empty`. An answered fill counts as activity for its
    /// database, and is logged: the fields, the entry's title and the
    /// database, never the site, whose host is in the entry's URL.
    pub(super) fn fill(&self, request: &FillRequest) -> Result<Values, Error> {
        let name = request.db.as_str();
        let db = || name.to_string();
        if !self.serves_logins(name) {
            return Err(Error::UnknownDb { db: db() });
        }
        let mut open = self.databases.open(name).map_err(|err| match err {
            OpenError::UnknownDb => Error::UnknownDb { db: db() },
            OpenError::Locked => Error::Locked { db: db() },
            OpenError::Stale => Error::Stale { db: db() },
        })?;

        let (values, title) = {
            let entry = open
                .entry(request.uuid)
                .ok_or_else(|| Error::NotFound { db: db() })?;
            let has: Vec<Field> = if request.from_search {
                fillable(&entry)
            } else {
                offered(&entry, &request.origin).map(|offered| offered.has)
            }
            .ok_or_else(|| Error::NotFound { db: db() })?
            .into_iter()
            .map(Field::from)
            .collect();
            let mut values: Vec<(Field, Zeroizing<String>)> = Vec::new();
            for &field in &request.fields {
                if values.iter().any(|(asked, _)| *asked == field) {
                    continue;
                }
                let value = has
                    .contains(&field)
                    .then(|| value(&entry, field))
                    .flatten()
                    .ok_or_else(|| Error::FieldEmpty { db: db() })?;
                values.push((field, value));
            }
            let title = unprotected(&entry, fields::TITLE)
                .map(str::to_owned)
                .unwrap_or_else(|| request.uuid.to_string());
            (values, title)
        };

        open.touch();
        let asked: Vec<&str> = values.iter().map(|(field, _)| field.name()).collect();
        log::info(format_args!(
            "filled {} of {title:?} from {name:?}{}",
            asked.join(", "),
            if request.from_search {
                ", found by search"
            } else {
                ""
            }
        ));
        // Posted once the database is let go.
        drop(open);
        self.notifier.notice(fill_notice(&asked, &title, name));
        Ok(Values(values))
    }
}

/// The longest entry title and database name the notification quotes.
const MAX_NOTIFIED_LEN: usize = 48;

/// The notification for a fill of `fields` of the entry titled `title` in
/// `database`. Never the site: the log doesn't say it either.
fn fill_notice(fields: &[&str], title: &str, database: &str) -> Notice {
    Notice {
        kind: Kind::Fill,
        headline: "Login filled".to_string(),
        detail: format!(
            "Filled {} of \"{}\" from \"{}\"",
            fields.join(", "),
            quoted(title, MAX_NOTIFIED_LEN),
            quoted(database, MAX_NOTIFIED_LEN),
        ),
        asking: Asking::NotAsked,
    }
}

/// The value of `field` of `entry`, `None` where there is none to give: the
/// entry has no such field, or its seed makes no code.
fn value(entry: &Entry<'_>, field: Field) -> Option<Zeroizing<String>> {
    let key = match field {
        Field::Username => fields::USERNAME,
        Field::Password => fields::PASSWORD,
        Field::Totp => return otp::code(entry),
    };
    entry
        .fields()
        .find(|stored| stored.key == key)
        .and_then(|stored| stored.value.shareable())
        .map(|text| Zeroizing::new(text.to_owned()))
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use uuid::Uuid;

    use super::super::testing::{Fixture, fixture, origin, site};
    use super::*;
    use kpa_core::clock::Moment;
    use kpa_core::databases::testing::TestEntry;

    const SEED: &str = "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&digits=6";

    /// One database, `personal`, unlocked and holding `entries`.
    fn with_entries(entries: Vec<TestEntry>) -> (Fixture, Vec<Uuid>) {
        let fx = fixture(&[("personal", true)]);
        fx.databases.install_for_test("personal", entries);
        let uuids = fx
            .databases
            .open("personal")
            .ok()
            .unwrap()
            .entries()
            .map(|entry| entry.uuid())
            .collect();
        (fx, uuids)
    }

    fn request(db: &str, uuid: Uuid, origin_text: &str, fields: &[Field]) -> FillRequest {
        FillRequest {
            origin: origin(origin_text),
            db: db.to_string(),
            uuid,
            fields: fields.to_vec(),
            from_search: false,
        }
    }

    /// The values of `fields` of an entry of `personal`, for
    /// `https://example.com`.
    fn fill_one(fx: &Fixture, uuid: Uuid, fields: &[Field]) -> Result<Values, Error> {
        fx.api
            .fill(&request("personal", uuid, "https://example.com", fields))
    }

    fn texts(values: &Values) -> Vec<(Field, &str)> {
        values
            .0
            .iter()
            .map(|(field, value)| (*field, value.as_str()))
            .collect()
    }

    fn full_entry() -> TestEntry {
        site("site", "example.com")
            .field("otp", SEED)
            .field("Notes", "private notes")
            .field("api-key", "k")
    }

    fn in_db(db: &str) -> Error {
        Error::FieldEmpty { db: db.to_string() }
    }

    /// A fill of what a search found, for the page `origin_text`.
    fn searched_fill(
        fx: &Fixture,
        db: &str,
        uuid: Uuid,
        origin_text: &str,
        fields: &[Field],
    ) -> Result<Values, Error> {
        fx.api.fill(&FillRequest {
            from_search: true,
            ..request(db, uuid, origin_text, fields)
        })
    }

    /// A searched fill skips the URL rule and nothing else: the entry is
    /// filled for a page its URLs don't lead to.
    #[test]
    fn an_entry_a_search_found_is_filled_whatever_its_urls_say() {
        let (fx, uuids) = with_entries(vec![
            site("elsewhere", "example.org"),
            TestEntry::new("no url")
                .field("UserName", "bob")
                .field("Password", "pw"),
            site("https only", "https://example.com"),
        ]);
        let not_found = Err(Error::NotFound {
            db: "personal".to_string(),
        });

        // The listing's rule still refuses what it always refused.
        assert_eq!(fill_one(&fx, uuids[0], &[Field::Password]), not_found);
        assert_eq!(fill_one(&fx, uuids[1], &[Field::Password]), not_found);
        // A search's pick doesn't: another site's entry, one with no URL, and
        // an `https` entry for an `http` page.
        let elsewhere = searched_fill(
            &fx,
            "personal",
            uuids[0],
            "https://example.com",
            &[Field::Password],
        );
        assert_eq!(texts(&elsewhere.unwrap()), [(Field::Password, "hunter2")]);
        let bare = searched_fill(
            &fx,
            "personal",
            uuids[1],
            "https://example.com",
            &[Field::Username, Field::Password],
        );
        assert_eq!(
            texts(&bare.unwrap()),
            [(Field::Username, "bob"), (Field::Password, "pw")]
        );
        let downgraded = searched_fill(
            &fx,
            "personal",
            uuids[2],
            "http://example.com",
            &[Field::Password],
        );
        assert!(downgraded.is_ok());
    }

    /// Everything else that keeps an entry from being filled holds for a
    /// searched fill too.
    #[test]
    fn a_searched_fill_is_refused_where_a_fill_of_a_listed_login_is() {
        let (fx, uuids) = with_entries(vec![
            site("recycled", "example.com").in_recycle_bin(),
            site("hidden", "example.com").hidden_from_browsers(),
            site("in a hidden group", "example.com").in_group_hidden_from_browsers(),
            TestEntry::new("nothing to fill").field("URL", "example.com"),
            TestEntry::new("no username")
                .field("URL", "example.com")
                .field("Password", "x"),
        ]);
        let not_found = || {
            Err(Error::NotFound {
                db: "personal".to_string(),
            })
        };

        for uuid in &uuids[..4] {
            let refused = searched_fill(
                &fx,
                "personal",
                *uuid,
                "https://example.com",
                &[Field::Password],
            );
            assert_eq!(refused, not_found());
        }
        assert_eq!(
            searched_fill(
                &fx,
                "personal",
                Uuid::new_v4(),
                "https://example.com",
                &[Field::Password]
            ),
            not_found()
        );
        // A field the entry lacks is still `field_empty`.
        assert_eq!(
            searched_fill(
                &fx,
                "personal",
                uuids[4],
                "https://elsewhere.test",
                &[Field::Password, Field::Username]
            ),
            Err(in_db("personal"))
        );
    }

    #[test]
    fn a_searched_fill_of_a_database_that_opts_out_or_is_locked_is_refused() {
        let fx = fixture(&[("personal", true), ("private", false), ("locked", true)]);
        fx.databases
            .install_for_test("private", vec![site("site", "example.com")]);
        let uuid = fx
            .databases
            .open("private")
            .ok()
            .unwrap()
            .entries()
            .next()
            .unwrap()
            .uuid();

        for (name, expected) in [
            (
                "private",
                Error::UnknownDb {
                    db: "private".to_string(),
                },
            ),
            (
                "locked",
                Error::Locked {
                    db: "locked".to_string(),
                },
            ),
            (
                "nope",
                Error::UnknownDb {
                    db: "nope".to_string(),
                },
            ),
        ] {
            assert_eq!(
                searched_fill(&fx, name, uuid, "https://example.com", &[Field::Password]),
                Err(expected),
                "{name}"
            );
        }
    }

    #[test]
    fn each_field_is_the_value_the_entry_stores() {
        let (fx, uuids) = with_entries(vec![full_entry()]);

        let username = fill_one(&fx, uuids[0], &[Field::Username]).unwrap();
        let password = fill_one(&fx, uuids[0], &[Field::Password]).unwrap();

        assert_eq!(texts(&username), [(Field::Username, "alice")]);
        assert_eq!(texts(&password), [(Field::Password, "hunter2")]);
    }

    #[test]
    fn totp_is_the_current_code_made_from_the_seed() {
        let (fx, uuids) = with_entries(vec![full_entry()]);

        let values = fill_one(&fx, uuids[0], &[Field::Totp]).unwrap();

        let code = &values.0[0].1;
        assert!(
            code.len() == 6 && code.chars().all(|c| c.is_ascii_digit()),
            "{code:?}"
        );
        // Made from the seed as `copy` makes it, in the same period.
        let open = fx.databases.open("personal").ok().unwrap();
        let expected = otp::code(&open.entries().next().unwrap()).unwrap();
        assert_eq!(code.as_str(), expected.as_str());
    }

    /// Only what the request names leaves, in the order it names them, once
    /// each; never the notes, another field, or the seed.
    #[test]
    fn only_the_fields_asked_for_are_answered_in_the_order_asked() {
        let (fx, uuids) = with_entries(vec![full_entry()]);

        let values = fill_one(
            &fx,
            uuids[0],
            &[Field::Password, Field::Username, Field::Password],
        )
        .unwrap();

        assert_eq!(
            texts(&values),
            [(Field::Password, "hunter2"), (Field::Username, "alice")]
        );
    }

    #[test]
    fn a_protected_value_is_filled_like_any_other() {
        let (fx, uuids) = with_entries(vec![
            TestEntry::new("site")
                .field("URL", "example.com")
                .protected_field("UserName", "secret user")
                .protected_field("Password", "secret pass"),
        ]);

        let values = fill_one(&fx, uuids[0], &[Field::Username, Field::Password]).unwrap();

        assert_eq!(
            texts(&values),
            [
                (Field::Username, "secret user"),
                (Field::Password, "secret pass")
            ]
        );
    }

    #[test]
    fn a_field_the_entry_lacks_is_field_empty_and_nothing_is_answered() {
        let (fx, uuids) = with_entries(vec![
            TestEntry::new("no username")
                .field("URL", "example.com")
                .field("Password", "x"),
            // A seed that makes no code is a field the entry lacks.
            TestEntry::new("bad seed")
                .field("URL", "example.com")
                .field("Password", "x")
                .field("otp", "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&period=0"),
        ]);

        assert_eq!(
            fill_one(&fx, uuids[0], &[Field::Password, Field::Username]),
            Err(in_db("personal"))
        );
        assert_eq!(
            fill_one(&fx, uuids[0], &[Field::Totp]),
            Err(in_db("personal"))
        );
        assert_eq!(
            fill_one(&fx, uuids[1], &[Field::Totp]),
            Err(in_db("personal"))
        );
        // What it has is still filled.
        assert!(fill_one(&fx, uuids[0], &[Field::Password]).is_ok());
    }

    #[test]
    fn an_entry_that_is_not_offered_for_the_origin_is_not_found() {
        let (fx, uuids) = with_entries(vec![
            site("elsewhere", "example.org"),
            site("recycled", "example.com").in_recycle_bin(),
            site("hidden", "example.com").hidden_from_browsers(),
            site("in a hidden group", "example.com").in_group_hidden_from_browsers(),
            TestEntry::new("nothing to fill").field("URL", "example.com"),
            site("https only", "https://example.com"),
        ]);
        let not_found = || {
            Err(Error::NotFound {
                db: "personal".to_string(),
            })
        };

        for uuid in &uuids[..5] {
            assert_eq!(fill_one(&fx, *uuid, &[Field::Password]), not_found());
        }
        // The same entry, for the page it doesn't match.
        assert_eq!(
            fx.api.fill(&request(
                "personal",
                uuids[5],
                "http://example.com",
                &[Field::Password]
            )),
            not_found()
        );
        assert!(fill_one(&fx, uuids[5], &[Field::Password]).is_ok());
    }

    #[test]
    fn an_entry_that_does_not_exist_is_not_found() {
        let (fx, _) = with_entries(vec![full_entry()]);

        assert_eq!(
            fill_one(&fx, Uuid::new_v4(), &[Field::Password]),
            Err(Error::NotFound {
                db: "personal".to_string()
            })
        );
    }

    #[test]
    fn a_database_that_is_unknown_or_opts_out_is_unknown_db() {
        let fx = fixture(&[("personal", true), ("private", false)]);
        fx.databases
            .install_for_test("private", vec![site("site", "example.com")]);
        let uuid = fx
            .databases
            .open("private")
            .ok()
            .unwrap()
            .entries()
            .next()
            .unwrap()
            .uuid();

        for name in ["private", "nope"] {
            let asked = request(name, uuid, "https://example.com", &[Field::Password]);
            assert_eq!(
                fx.api.fill(&asked),
                Err(Error::UnknownDb {
                    db: name.to_string()
                }),
                "{name}"
            );
        }
    }

    #[test]
    fn a_locked_database_is_locked_and_a_changed_file_is_stale() {
        let fx = fixture(&[("personal", true)]);
        let asked = request(
            "personal",
            Uuid::new_v4(),
            "https://example.com",
            &[Field::Password],
        );
        let in_personal = |make: fn(String) -> Error| Err(make("personal".to_string()));
        assert_eq!(fx.api.fill(&asked), in_personal(|db| Error::Locked { db }));

        fx.databases
            .install_for_test("personal", vec![site("site", "example.com")]);
        fx.databases.change_file_for_test("personal");
        assert_eq!(fx.api.fill(&asked), in_personal(|db| Error::Stale { db }));
        // The read locked it.
        assert_eq!(fx.api.fill(&asked), in_personal(|db| Error::Locked { db }));
    }

    /// How long `personal` has left before it is locked for being idle, as
    /// of `at`.
    fn idle_left(fx: &Fixture, at: Moment) -> Duration {
        fx.databases.open("personal").ok().unwrap().idle_left(at)
    }

    #[test]
    fn an_answered_fill_is_activity_and_a_refused_one_is_not() {
        let (fx, uuids) = with_entries(vec![
            full_entry(),
            TestEntry::new("no username")
                .field("URL", "example.com")
                .field("Password", "x"),
        ]);
        let at = Moment::now() + Duration::from_secs(60);
        let before = idle_left(&fx, at);
        std::thread::sleep(Duration::from_millis(5));

        assert!(fill_one(&fx, uuids[0], &[Field::Password]).is_ok());
        let answered = idle_left(&fx, at);
        std::thread::sleep(Duration::from_millis(5));
        assert!(fill_one(&fx, Uuid::new_v4(), &[Field::Password]).is_err());
        assert!(fill_one(&fx, uuids[1], &[Field::Username]).is_err());
        let after_refused = idle_left(&fx, at);

        assert!(answered > before, "{before:?} then {answered:?}");
        assert_eq!(after_refused, answered);
    }

    #[test]
    fn a_fill_notifies_with_the_fields_the_entry_and_the_database_but_not_the_site() {
        let (fx, uuids) = with_entries(vec![site("Git\"Hub\n", "https://example.com")]);

        fill_one(&fx, uuids[0], &[Field::Username, Field::Password]).expect("filled");

        let notified = fx.notified();
        assert_eq!(notified.len(), 1);
        assert_eq!(notified[0].headline, "Login filled");
        assert_eq!(
            notified[0].detail,
            "Filled username, password of \"Git\\\"Hub\\u000a\" from \"personal\""
        );
        assert!(!notified[0].detail.contains("example.com"));
    }

    #[test]
    fn a_fill_that_fails_does_not_notify() {
        let (fx, uuids) = with_entries(vec![site("GitHub", "https://example.com")]);

        assert!(fill_one(&fx, uuids[0], &[Field::Totp]).is_err());

        assert!(fx.notified().is_empty());
    }
}
