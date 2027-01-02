//! The library the Android app loads (`libkpa_android.so`): the Android front
//! ends over `kpa-core`. UniFFI turns its exported types into the Kotlin
//! classes the app calls.

pub mod frontends;
pub mod requesters;

uniffi::setup_scaffolding!();

#[cfg(test)]
mod fixtures;
mod master_password;
mod session;
mod settings;
mod source;
mod unlock;

use std::path::Path;
use std::sync::Arc;

pub use frontends::app::App;
pub use frontends::fill::Fill;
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
    /// `documents` is how the core reaches the documents the user picked.
    #[uniffi::constructor]
    pub fn new(storage: String, documents: Arc<dyn Documents>) -> Arc<Self> {
        Arc::new(Self {
            session: session::Session::new(Path::new(&storage), documents),
        })
    }

    /// kpa's release: the workspace's version, which all three crates and the
    /// app share. Not the version of the database format.
    pub fn kpa_version(&self) -> String {
        env!("CARGO_PKG_VERSION").to_owned()
    }

    /// The fill service's front end.
    pub fn fill(&self) -> Arc<Fill> {
        Fill::new(Arc::clone(&self.session))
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
        );
        assert_eq!(core.kpa_version(), env!("CARGO_PKG_VERSION"));
        assert!(core.app().databases().is_empty());
    }
}
