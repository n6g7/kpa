//! The library the Android app loads (`libkpa_android.so`): the Android front
//! ends over `kpa-core`. UniFFI turns its exported types into the Kotlin
//! classes the app calls.

pub mod frontends;
pub mod requesters;

uniffi::setup_scaffolding!();

use std::sync::Arc;

/// kpa's core, which the app creates once when its process starts and keeps
/// until the process ends.
#[derive(uniffi::Object)]
pub struct KpaCore {}

#[uniffi::export]
impl KpaCore {
    #[uniffi::constructor]
    pub fn new() -> Arc<Self> {
        Arc::new(Self {})
    }

    /// kpa's release: the workspace's version, which all three crates and the
    /// app share. Not the version of the database format.
    pub fn kpa_version(&self) -> String {
        env!("CARGO_PKG_VERSION").to_owned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reports_the_workspace_version() {
        assert_eq!(KpaCore::new().kpa_version(), env!("CARGO_PKG_VERSION"));
    }
}
