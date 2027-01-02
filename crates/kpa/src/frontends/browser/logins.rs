//! The `logins` op: the entries offered for a page, from every unlocked
//! database that serves logins, in the order they are shown (`docs/browser.md`
//! § 4.5, § 5.1), and the locked databases the user could unlock to see more.

use super::icons::{Note, Row, Shown, shown};
use super::proto::{Field, Login, Logins};
use super::{Api, unprotected};
use kpa_core::databases::{OpenError, fields};
use kpa_core::logins::{Closeness, offered, order_offered, sort_key};
use kpa_core::web_origin::Origin;

impl Api {
    /// The logins for `origin`. Nothing is counted as activity: opening the
    /// popup on page after page keeps no database unlocked. A database whose
    /// file changed is locked by the read and listed with the locked ones.
    ///
    /// The order: an entry whose URL's host is the page's own before one
    /// that matches through a parent domain, the closer parent first; then by
    /// title; then by the databases' order in the config.
    pub(super) fn logins(&self, origin: &Origin) -> Logins {
        let mut listed: Vec<(Closeness, String, (Login, Option<Note>))> = Vec::new();
        let mut locked = Vec::new();
        for served in self.databases.served().iter().filter(|db| db.serves.logins) {
            match self.databases.open(&served.name) {
                Ok(open) => listed.extend(open.entries().filter_map(|entry| {
                    let offered = offered(&entry, origin)?;
                    let title = unprotected(&entry, fields::TITLE).map(str::to_owned);
                    let Shown { icon, note } = shown(&entry);
                    let login = Login {
                        db: served.name.clone(),
                        uuid: entry.uuid(),
                        username: unprotected(&entry, fields::USERNAME).map(str::to_owned),
                        has: offered.has.into_iter().map(Field::from).collect(),
                        title,
                        icon,
                    };
                    Some((
                        offered.closeness,
                        sort_key(login.title.as_deref()),
                        (login, note),
                    ))
                })),
                Err(OpenError::Locked | OpenError::Stale) => locked.push(served.name.clone()),
                // The config names it, so the core knows it.
                Err(OpenError::UnknownDb) => {}
            }
        }
        order_offered(&mut listed);
        let (mut logins, notes): (Vec<Login>, Vec<Option<Note>>) = listed
            .into_iter()
            .map(|(_, _, (login, note))| (login, note))
            .unzip();
        let icons = self.attach_images(logins.iter_mut().zip(notes).map(|(login, note)| Row {
            db: login.db.as_str(),
            uuid: login.uuid,
            note,
            icon: &mut login.icon,
        }));
        Logins {
            logins,
            locked,
            icons,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::time::Duration;

    use super::super::testing::{fixture, origin, site};
    use super::*;
    use kpa_core::databases::Databases;
    use kpa_core::databases::testing::TestEntry;

    /// An `Api` over databases named, in order, with `serve_logins` as
    /// given. None is unlocked until a test installs entries.
    fn api(databases: &[(&str, bool)]) -> (Api, Arc<Databases>) {
        let fx = fixture(databases);
        (fx.api, fx.databases)
    }

    /// The database and title of each login, in the order they are listed.
    fn listed(answer: &Logins) -> Vec<(&str, &str)> {
        answer
            .logins
            .iter()
            .map(|login| (login.db.as_str(), login.title.as_deref().unwrap_or("")))
            .collect()
    }

    /// `docs/browser.md` § 4.5: the page's own host before a parent domain,
    /// the closer parent first; then by title; then by the databases' order.
    #[test]
    fn logins_come_by_closeness_then_title_then_database() {
        let (api, core) = api(&[("personal", true), ("work", true)]);
        core.install_for_test(
            "personal",
            vec![
                site("zed", "example.com"),
                site("Beta", "https://login.example.com"),
                site("alpha", "https://eu.login.example.com"),
                site("same", "example.com"),
            ],
        );
        core.install_for_test(
            "work",
            vec![
                site("same", "example.com"),
                site("work site", "https://eu.login.example.com"),
                site("deep", "https://example.com"),
            ],
        );

        let answer = api.logins(&origin("https://eu.login.example.com"));

        assert_eq!(
            listed(&answer),
            [
                // The page's own host.
                ("personal", "alpha"),
                ("work", "work site"),
                // One label up.
                ("personal", "Beta"),
                // Two labels up: by title without regard to case, and the
                // databases' order breaks the tie between the two entries
                // called "same".
                ("work", "deep"),
                ("personal", "same"),
                ("work", "same"),
                ("personal", "zed"),
            ]
        );
        assert!(answer.locked.is_empty());
    }

    #[test]
    fn a_login_says_what_it_has_and_leaves_out_what_is_protected_or_empty() {
        let (api, core) = api(&[("personal", true)]);
        core.install_for_test(
            "personal",
            vec![
                TestEntry::new("full")
                    .field("URL", "example.com")
                    .field("UserName", "alice")
                    .field("Password", "x")
                    .field("otp", "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP"),
                TestEntry::new("only a code")
                    .field("URL", "example.com")
                    .field("otp", "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP"),
                TestEntry::new("")
                    .field("URL", "example.com")
                    .protected_field("Title", "secret title")
                    .protected_field("UserName", "secret user")
                    .field("Password", "x"),
            ],
        );

        let answer = api.logins(&origin("https://example.com"));

        // Entries without a title shown sort first.
        let json = serde_json::to_value(&answer.logins).expect("serializes");
        assert_eq!(
            json,
            serde_json::json!([
                {
                    "db": "personal",
                    "uuid": answer.logins[0].uuid,
                    "has": ["username", "password"],
                },
                {
                    "db": "personal",
                    "uuid": answer.logins[1].uuid,
                    "title": "full",
                    "username": "alice",
                    "has": ["username", "password", "totp"],
                },
                {
                    "db": "personal",
                    "uuid": answer.logins[2].uuid,
                    "title": "only a code",
                    "has": ["totp"],
                },
            ])
        );
    }

    #[test]
    fn the_locked_databases_that_serve_logins_are_listed_beside_the_matches() {
        let (api, core) = api(&[
            ("open", true),
            ("locked", true),
            ("also locked", true),
            ("private", false),
        ]);
        core.install_for_test("open", vec![site("site", "example.com")]);

        let answer = api.logins(&origin("https://example.com"));

        assert_eq!(listed(&answer), [("open", "site")]);
        assert_eq!(answer.locked, ["locked", "also locked"]);
        // Whether or not anything matched.
        let answer = api.logins(&origin("https://example.org"));
        assert!(answer.logins.is_empty());
        assert_eq!(answer.locked, ["locked", "also locked"]);
    }

    #[test]
    fn a_database_that_opts_out_is_neither_listed_nor_locked() {
        let (api, core) = api(&[("public", true), ("private", false), ("secret", false)]);
        core.install_for_test("public", vec![site("public site", "example.com")]);
        core.install_for_test("private", vec![site("private site", "example.com")]);

        let answer = api.logins(&origin("https://example.com"));

        assert_eq!(listed(&answer), [("public", "public site")]);
        assert!(answer.locked.is_empty());
    }

    #[test]
    fn a_database_whose_file_changed_is_locked_by_the_read_and_listed_as_locked() {
        let (api, core) = api(&[("personal", true)]);
        core.install_for_test("personal", vec![site("site", "example.com")]);
        core.change_file_for_test("personal");

        let answer = api.logins(&origin("https://example.com"));

        assert!(answer.logins.is_empty());
        assert_eq!(answer.locked, ["personal"]);
        assert!(!core.any_unlocked());
    }

    #[test]
    fn listing_logins_is_not_activity() {
        let (api, core) = api(&[("personal", true)]);
        core.install_for_test("personal", vec![site("site", "example.com")]);
        // How long the database has left, as of a moment a minute from now.
        let later = kpa_core::clock::Moment::now() + Duration::from_secs(60);
        let left = || core.open("personal").expect("unlocked").idle_left(later);
        let before = left();

        api.logins(&origin("https://example.com"));

        assert_eq!(left(), before);
    }
}
