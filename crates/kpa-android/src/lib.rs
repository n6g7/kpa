//! The library the Android app loads (`libkpa_android.so`): the Android front
//! ends over `kpa-core`. UniFFI turns its exported types into the Kotlin
//! classes the app calls.

pub mod frontends;
pub mod requesters;

uniffi::setup_scaffolding!();

mod enclave;
#[cfg(test)]
mod fixtures;
mod master_password;
#[cfg(test)]
mod quick_unlock_tests;
mod session;
mod settings;
mod source;
mod unlock;

use std::path::Path;
use std::sync::Arc;

pub use enclave::{DialogEnd, Keystore, KeystoreError};
pub use frontends::app::App;
pub use master_password::MasterPassword;
pub use source::{DocumentError, DocumentMetadata, Documents};

/// kpa's core, which the app creates once when its process starts and keeps
/// until the process ends.
#[derive(uniffi::Object)]
pub struct KpaCore {
    session: Arc<session::Session>,
}

#[uniffi::export]
impl KpaCore {
    /// Reads the app's settings from `storage`, its private directory that
    /// backups leave out, and builds the core with every database locked.
    /// `documents` is how the core reaches the documents the user picked,
    /// `keystore` is quick unlock's Keystore and biometric dialog, and
    /// `boot_count` is Android's count of boots, which tells the sealed
    /// passwords of an earlier boot from this one's.
    #[uniffi::constructor]
    pub fn new(
        storage: String,
        documents: Arc<dyn Documents>,
        keystore: Arc<dyn Keystore>,
        boot_count: i64,
    ) -> Arc<Self> {
        Arc::new(Self {
            session: session::Session::new(Path::new(&storage), documents, keystore, boot_count),
        })
    }

    /// kpa's release: the workspace's version, which all three crates and the
    /// app share. Not the version of the database format.
    pub fn kpa_version(&self) -> String {
        env!("CARGO_PKG_VERSION").to_owned()
    }

    /// The app's own screen.
    pub fn app(&self) -> Arc<App> {
        App::new(Arc::clone(&self.session))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::source::testing::FakeDocuments;

    #[test]
    fn reports_the_workspace_version() {
        let dir = tempfile::tempdir().unwrap();
        let core = KpaCore::new(
            dir.path().to_str().unwrap().to_string(),
            Arc::new(FakeDocuments::default()),
            Arc::new(crate::enclave::testing::FakeKeystore::default()),
            1,
        );
        assert_eq!(core.kpa_version(), env!("CARGO_PKG_VERSION"));
        assert!(core.app().databases().is_empty());
    }
}
