//! `passkeys`: the passkeys the unlocked databases hold and the entries
//! skipped, found as `list` reads the databases, how a sign-in with each is
//! approved, and how many each locked database held at its last unlock.

use super::Api;
use super::proto::{PasskeysReport, PasskeysRequest, ReadError, WirePasskey, WireSkippedPasskey};

impl Api {
    /// Scans the unlocked databases for passkeys, as `ssh_keys` scans them for
    /// SSH keys. A request for every database lists the locked ones in the
    /// report, with the number of passkeys each held at its last unlock where
    /// kpa kept it; one that names a database fails on it if it is locked.
    /// Unlike those two it is not activity: a listing doesn't keep a database
    /// unlocked.
    pub(super) fn passkeys(&self, request: &PasskeysRequest) -> Result<PasskeysReport, ReadError> {
        let mut report = PasskeysReport::default();
        report.locked = self.read_covered(request.db.as_deref(), |name, open| {
            let scan = crate::passkeys::scan(open);
            if !scan.found.is_empty() && !self.serves_passkeys(name) {
                report.not_served.push(name.to_string());
            }
            let config = self
                .databases
                .configs()
                .iter()
                .find(|config| config.name == name)
                .expect("`read_covered` reads configured databases");
            report.passkeys.extend(scan.found.into_iter().map(|found| {
                let settings = config.passkey_settings(found.passkey.relying_party());
                WirePasskey {
                    db: name.to_string(),
                    entry: found.passkey.entry,
                    site: found.passkey.shown_relying_party().map(str::to_owned),
                    confirm: settings.confirm,
                    autofill: settings.autofill,
                    account: found.passkey.account,
                    title: found.passkey.title,
                    algorithm: found.algorithm.to_string(),
                }
            }));
            report
                .skipped
                .extend(scan.skipped.into_iter().map(|skipped| WireSkippedPasskey {
                    db: name.to_string(),
                    entry: skipped.entry,
                    title: skipped.title,
                    reason: skipped.reason.to_string(),
                }));
        })?;
        report.at_last_unlock = report
            .locked
            .iter()
            .filter(|name| self.serves_passkeys(name))
            .filter_map(|name| Some((name.clone(), self.passkey_cache.count(name)?)))
            .collect();
        Ok(report)
    }

    /// Whether `name` is a configured database that sets `serve_passkeys`.
    fn serves_passkeys(&self, name: &str) -> bool {
        self.databases
            .configs()
            .iter()
            .any(|config| config.name == name && config.serve_passkeys)
    }
}

#[cfg(test)]
mod tests {
    use crate::lock_cause::LockCause;
    use std::collections::BTreeMap;
    use std::time::Duration;

    use super::*;
    use crate::clock::Moment;
    use crate::config::Confirm;
    use crate::databases::testing::TestEntry;
    use crate::frontends::control::testing::{Fixture, fixture, fixture_of, fixture_with};
    use crate::passkeys::testing::{self, Armour, passkey_entry};

    const HOUR: Duration = Duration::from_secs(3600);

    fn es256_key() -> String {
        testing::pem(&testing::es256_der(), Armour::Lines)
    }

    fn request(db: Option<&str>) -> PasskeysRequest {
        PasskeysRequest {
            db: db.map(str::to_string),
        }
    }

    fn passkeys_of(fx: &Fixture, db: Option<&str>) -> Result<PasskeysReport, ReadError> {
        fx.api.passkeys(&request(db))
    }

    /// Every unlocked database's passkeys come back in config order, each with
    /// the database it is in, and the locked databases are named.
    #[test]
    fn passkeys_are_read_from_every_unlocked_database() {
        let fx = fixture_with(&["personal", "work", "archive"], "");
        fx.databases.install_for_test(
            "work",
            vec![
                passkey_entry("Work", "work.example", &es256_key()).field("UserName", "bob"),
                passkey_entry("Broken", "work.example", "not a key"),
            ],
        );
        fx.databases.install_for_test(
            "personal",
            vec![
                passkey_entry("GitHub", "github.com", &es256_key())
                    .field("KPEX_PASSKEY_USERNAME", "alice"),
                TestEntry::new("A login").field("UserName", "carol"),
            ],
        );

        let report = passkeys_of(&fx, None).expect("scanned");

        let found: Vec<_> = report
            .passkeys
            .iter()
            .map(|p| (p.db.as_str(), p.site.as_deref(), p.account.as_str()))
            .collect();
        assert_eq!(
            found,
            [
                ("personal", Some("github.com"), "alice"),
                ("work", Some("work.example"), "bob")
            ]
        );
        assert_eq!(report.passkeys[0].title.as_deref(), Some("GitHub"));
        assert_eq!(report.passkeys[0].algorithm, "ES256");
        assert_eq!(report.skipped.len(), 1);
        assert_eq!(report.skipped[0].db, "work");
        assert_eq!(report.skipped[0].title.as_deref(), Some("Broken"));
        assert_eq!(
            report.skipped[0].reason,
            "a private key that isn't PKCS#8 kpa can read"
        );
        assert_eq!(report.locked, ["archive"]);
    }

    /// A database that doesn't set `serve_passkeys` is read all the same, and
    /// named, so the report shows what turning it on would serve. One that
    /// serves them, and one with no passkey, is not named.
    #[test]
    fn the_databases_that_do_not_serve_their_passkeys_are_named() {
        let fx = fixture_of(
            "[[database]]\nname = \"personal\"\npath = \"a.kdbx\"\nserve_passkeys = true\n\n\
             [[database]]\nname = \"work\"\npath = \"b.kdbx\"\n\n\
             [[database]]\nname = \"spare\"\npath = \"c.kdbx\"\n\n\
             [[database]]\nname = \"broken\"\npath = \"d.kdbx\"\n\n\
             [[database]]\nname = \"archive\"\npath = \"e.kdbx\"\n",
        );
        for name in ["personal", "work"] {
            fx.databases.install_for_test(
                name,
                vec![passkey_entry("Site", "site.example", &es256_key())],
            );
        }
        fx.databases.install_for_test("spare", vec![]);
        // Only entries kpa can't serve: nothing to name it for.
        fx.databases.install_for_test(
            "broken",
            vec![passkey_entry("Site", "site.example", "not a key")],
        );

        let report = passkeys_of(&fx, None).expect("scanned");

        assert_eq!(report.passkeys.len(), 2);
        assert_eq!(report.not_served, ["work"]);
        assert_eq!(report.locked, ["archive"]);
        assert_eq!(
            passkeys_of(&fx, Some("personal"))
                .expect("scanned")
                .not_served,
            Vec::<String>::new()
        );
        assert_eq!(
            passkeys_of(&fx, Some("work")).expect("scanned").not_served,
            ["work"]
        );
        let wire = serde_json::to_string(&passkeys_of(&fx, Some("personal")).expect("scanned"))
            .expect("serializes");
        assert!(!wire.contains("not_served"), "{wire}");
    }

    /// A locked database that serves passkeys says how many it held at its last
    /// unlock, from what kpa kept. One never unlocked has no count, and neither
    /// has one that doesn't serve passkeys. One that is unlocked is scanned, so
    /// it has none. Nothing is said of a passkey beyond the number.
    #[test]
    fn a_locked_database_says_how_many_passkeys_it_held_at_its_last_unlock() {
        let fx = fixture_of(
            "[[database]]\nname = \"personal\"\npath = \"a.kdbx\"\nserve_passkeys = true\n\n\
             [[database]]\nname = \"work\"\npath = \"b.kdbx\"\nserve_passkeys = true\n\n\
             [[database]]\nname = \"spare\"\npath = \"c.kdbx\"\n\n\
             [[database]]\nname = \"archive\"\npath = \"d.kdbx\"\nserve_passkeys = true\n\n\
             [[database]]\nname = \"open\"\npath = \"e.kdbx\"\nserve_passkeys = true\n",
        );
        let one = |site: &str| passkey_entry("Site", site, &es256_key());
        fx.databases
            .install_for_test("personal", vec![one("a.example"), one("b.example")]);
        fx.databases
            .install_for_test("work", vec![one("c.example")]);
        fx.databases
            .install_for_test("spare", vec![one("d.example")]);
        fx.databases.install_for_test("open", vec![]);
        fx.databases.lock_all(LockCause::UserRequest);
        fx.databases
            .install_for_test("open", vec![one("e.example")]);

        let report = passkeys_of(&fx, None).expect("scanned");

        assert_eq!(report.locked, ["personal", "work", "spare", "archive"]);
        assert_eq!(
            report.at_last_unlock,
            BTreeMap::from([("personal".to_string(), 2), ("work".to_string(), 1)])
        );
        assert_eq!(report.passkeys.len(), 1);
        let wire = serde_json::to_string(&report).expect("serializes");
        assert!(
            wire.contains(r#""at_last_unlock":{"personal":2,"work":1}"#),
            "{wire}"
        );
        // A request that names a locked database still fails on it.
        assert_eq!(
            passkeys_of(&fx, Some("work")),
            Err(ReadError::Locked {
                db: "work".to_string()
            })
        );
    }

    /// A database that serves passkeys and has been locked since an unlock that
    /// found none has a count of none, which is not the same as no count.
    #[test]
    fn a_locked_database_that_held_none_says_so() {
        let fx = fixture_of(
            "[[database]]\nname = \"personal\"\npath = \"a.kdbx\"\nserve_passkeys = true\n",
        );
        fx.databases.install_for_test("personal", vec![]);
        fx.databases.lock_all(LockCause::UserRequest);

        let report = passkeys_of(&fx, None).expect("scanned");

        assert_eq!(
            report.at_last_unlock,
            BTreeMap::from([("personal".to_string(), 0)])
        );
    }

    /// A request that names a database reads that one, and fails on one that
    /// is locked or unknown.
    #[test]
    fn a_named_database_is_read_alone_and_fails_when_locked_or_unknown() {
        let fx = fixture();
        fx.databases.install_for_test(
            "personal",
            vec![passkey_entry("A", "a.example", &es256_key())],
        );

        let named = passkeys_of(&fx, Some("personal")).expect("scanned");
        assert_eq!(named.passkeys.len(), 1);
        assert!(named.locked.is_empty());
        assert_eq!(
            passkeys_of(&fx, Some("work")),
            Err(ReadError::Locked {
                db: "work".to_string()
            })
        );
        assert_eq!(
            passkeys_of(&fx, Some("nope")),
            Err(ReadError::UnknownDb {
                db: "nope".to_string()
            })
        );
    }

    /// A protected site id is left out of what is reported, though the passkey
    /// is, and so is a protected title.
    #[test]
    fn a_protected_site_and_title_are_not_reported() {
        let fx = fixture();
        fx.databases.install_for_test(
            "personal",
            vec![
                TestEntry::new("")
                    .protected_field("Title", "SECRET-TITLE")
                    .protected_field("KPEX_PASSKEY_RELYING_PARTY", "secret.example")
                    .field("KPEX_PASSKEY_CREDENTIAL_ID", "aWQ")
                    .field("KPEX_PASSKEY_USER_HANDLE", "aGFuZGxl")
                    .field("KPEX_PASSKEY_PRIVATE_KEY_PEM", &es256_key()),
            ],
        );

        let report = passkeys_of(&fx, None).expect("scanned");

        assert_eq!(report.passkeys.len(), 1);
        assert_eq!(report.passkeys[0].site, None);
        assert_eq!(report.passkeys[0].title, None);
        let wire = serde_json::to_string(&report).expect("serializes");
        for secret in ["SECRET-TITLE", "secret.example"] {
            assert!(!wire.contains(secret), "{secret} in {wire}");
        }
    }

    /// Nothing about the key, the credential id or the user handle is in the
    /// report.
    #[test]
    fn the_report_has_no_key_credential_id_or_user_handle() {
        let fx = fixture();
        let key = es256_key();
        fx.databases.install_for_test(
            "personal",
            vec![passkey_entry("GitHub", "github.com", &key)],
        );

        let report = passkeys_of(&fx, None).expect("scanned");

        let wire = serde_json::to_string(&report).expect("serializes");
        let body = key.lines().nth(1).expect("the key's first line");
        for secret in [
            body,
            &testing::id_text(testing::CREDENTIAL_ID),
            &testing::id_text(testing::USER_HANDLE),
            "credential-id",
            "user-handle",
            "KPEX_PASSKEY",
        ] {
            assert!(!wire.contains(secret), "{secret} in {wire}");
        }
    }

    /// Listing passkeys is not activity: no database it reads has its idle
    /// timer reset.
    #[test]
    fn reading_passkeys_does_not_reset_an_idle_timer() {
        let fx = fixture_with(&["personal", "work"], "idle_timeout = \"1h\"");
        fx.databases.install_for_test("personal", vec![]);
        fx.databases.install_for_test("work", vec![]);
        std::thread::sleep(Duration::from_millis(20));
        let before = Moment::now();

        passkeys_of(&fx, Some("personal")).expect("scanned");

        let at = before + HOUR - Duration::from_millis(10);
        let survives = |name: &str| {
            fx.databases.expire_idle(at);
            fx.databases
                .snapshot()
                .iter()
                .any(|snapshot| snapshot.name == name && !snapshot.is_locked())
        };
        assert!(!survives("personal"), "the scan did not reset it");
        assert!(!survives("work"), "the other kept running");
    }

    /// A file that changed since the unlock fails the scan, naming the
    /// database, and locks it.
    #[test]
    fn a_stale_database_fails_the_scan_and_is_locked() {
        let fx = fixture();
        fx.databases.install_for_test("personal", vec![]);
        fx.databases.change_file_for_test("personal");

        assert_eq!(
            passkeys_of(&fx, None),
            Err(ReadError::Stale {
                db: "personal".to_string()
            })
        );
        assert!(!fx.databases.any_unlocked());
    }

    /// Each passkey carries how a sign-in with it is approved and whether a page
    /// that waits is answered: its site's override in its own database, and
    /// `"always"` with its database's `autofill_passkeys` where there is none
    /// (and where an override sets no `autofill`), in a database that doesn't
    /// serve passkeys too, and whatever another database says of the same site.
    /// A passkey whose site is protected, and so left out of the report, has its
    /// site's override all the same.
    #[test]
    fn each_passkey_says_how_its_site_is_set_in_its_database() {
        let fx = fixture_of(
            "[[database]]\nname = \"personal\"\npath = \"a.kdbx\"\nserve_passkeys = true\n\n\
             [[database.passkey]]\nrelying_party = \"once.example\"\nconfirm = \"once\"\n\
             autofill = true\n\n\
             [[database.passkey]]\nrelying_party = \"never.example\"\nconfirm = \"never\"\n\n\
             [[database.passkey]]\nrelying_party = \"hidden.example\"\nconfirm = \"never\"\n\
             autofill = true\n\n\
             [[database]]\nname = \"work\"\npath = \"b.kdbx\"\nserve_passkeys = true\n\
             autofill_passkeys = true\n\n\
             [[database.passkey]]\nrelying_party = \"once.example\"\nconfirm = \"never\"\n\n\
             [[database]]\nname = \"spare\"\npath = \"c.kdbx\"\n",
        );
        let hidden = TestEntry::new("Hidden")
            .protected_field("KPEX_PASSKEY_RELYING_PARTY", "hidden.example")
            .protected_field(
                "KPEX_PASSKEY_CREDENTIAL_ID",
                &testing::id_text(testing::CREDENTIAL_ID),
            )
            .protected_field(
                "KPEX_PASSKEY_USER_HANDLE",
                &testing::id_text(testing::USER_HANDLE),
            )
            .protected_field("KPEX_PASSKEY_PRIVATE_KEY_PEM", &es256_key());
        let one = |site: &str| passkey_entry("Site", site, &es256_key());
        fx.databases.install_for_test(
            "personal",
            vec![
                one("plain.example"),
                one("once.example"),
                one("never.example"),
                hidden,
            ],
        );
        fx.databases
            .install_for_test("work", vec![one("once.example"), one("never.example")]);
        fx.databases
            .install_for_test("spare", vec![one("never.example")]);

        let report = passkeys_of(&fx, None).expect("scanned");

        let confirms: Vec<_> = report
            .passkeys
            .iter()
            .map(|p| (p.db.as_str(), p.site.as_deref(), p.confirm, p.autofill))
            .collect();
        assert_eq!(
            confirms,
            [
                ("personal", Some("plain.example"), Confirm::Always, false),
                ("personal", Some("once.example"), Confirm::Once, true),
                ("personal", Some("never.example"), Confirm::Never, false),
                ("personal", None, Confirm::Never, true),
                ("work", Some("once.example"), Confirm::Never, true),
                ("work", Some("never.example"), Confirm::Always, true),
                ("spare", Some("never.example"), Confirm::Always, false),
            ]
        );
    }
}
