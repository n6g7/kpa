//! The records a sealed password leaves in the app's no-backup storage, one
//! file for each database, and the boot each belongs to.

use std::collections::HashSet;
use std::fs;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use serde::{Deserialize, Serialize};

/// One sealed password as the app's storage holds it.
#[derive(Serialize, Deserialize)]
pub(super) struct StoredSeal {
    /// Tells this record from another of the same database: a seal that
    /// replaced it leaves no claim to delete the new one.
    pub(super) id: String,
    /// The boot it was sealed in (Android's boot count).
    pub(super) boot: i64,
    /// [`kpa_core::clock::Moment::reading`] of the seal, in milliseconds.
    pub(super) sealed_at_millis: u64,
    /// The AES key, wrapped with the database's public key.
    pub(super) wrapped_key: String,
    pub(super) nonce: String,
    pub(super) ciphertext: String,
}

/// The records in the app's no-backup storage, one file for each database.
pub(crate) struct Records {
    pub(super) dir: PathBuf,
    boot: i64,
    // Saves and deletes one at a time: a delete that checks a record's id
    // can't delete what a save has just put there.
    lock: Mutex<()>,
}

impl Records {
    /// `storage` is the app's private directory that backups leave out;
    /// `boot` is the boot count now, or negative if Android didn't say. With
    /// no boot to tell a record's from an earlier one's, nothing is kept.
    pub(crate) fn new(storage: &Path, boot: i64) -> Records {
        Records {
            dir: storage.join("quick-unlock"),
            boot,
            lock: Mutex::new(()),
        }
    }

    pub(super) fn boot(&self) -> i64 {
        self.boot
    }

    pub(super) fn path(&self, alias: &str) -> PathBuf {
        self.dir.join(format!("{alias}.json"))
    }

    pub(super) fn save(&self, alias: &str, record: &StoredSeal) -> io::Result<()> {
        if self.boot < 0 {
            return Err(io::Error::other("the boot count is unknown"));
        }
        let _guard = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        fs::create_dir_all(&self.dir)?;
        let json = serde_json::to_vec(record).map_err(io::Error::other)?;
        let temporary = self.path(alias).with_extension("json.new");
        let written = fs::File::create(&temporary).and_then(|mut file| {
            file.write_all(&json)?;
            file.sync_all()
        });
        match written.and_then(|()| fs::rename(&temporary, self.path(alias))) {
            Ok(()) => Ok(()),
            Err(err) => {
                let _ = fs::remove_file(&temporary);
                Err(err)
            }
        }
    }

    /// Deletes the record of `alias` if it is the one with `id`.
    pub(super) fn remove_if(&self, alias: &str, id: &str) {
        let _guard = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        if read(&self.path(alias)).is_some_and(|record| record.id == id) {
            let _ = fs::remove_file(self.path(alias));
        }
    }

    /// Deletes the record of `alias`, whichever it is.
    pub(super) fn remove(&self, alias: &str) {
        let _guard = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        let _ = fs::remove_file(self.path(alias));
    }

    /// The record of `alias`, if it was sealed in this boot. One from another
    /// boot, or that can't be read, is deleted unread.
    pub(super) fn take_current(&self, alias: &str) -> Option<StoredSeal> {
        let _guard = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        let path = self.path(alias);
        let record = read(&path).filter(|record| self.boot >= 0 && record.boot == self.boot);
        if record.is_none() {
            let _ = fs::remove_file(&path);
        }
        record
    }

    /// Deletes every record but those of `kept` (aliases).
    pub(super) fn sweep(&self, kept: &HashSet<String>) {
        let _guard = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        let Ok(entries) = fs::read_dir(&self.dir) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let keep = path
                .file_stem()
                .and_then(|stem| stem.to_str())
                .is_some_and(|stem| kept.contains(stem))
                && path.extension().is_some_and(|ext| ext == "json");
            if !keep {
                let _ = fs::remove_file(path);
            }
        }
    }
}

/// A record is a few hundred bytes: what is larger is not one.
const MAX_RECORD_BYTES: u64 = 16 * 1024;

fn read(path: &Path) -> Option<StoredSeal> {
    let mut bytes = Vec::new();
    fs::File::open(path)
        .ok()?
        .take(MAX_RECORD_BYTES + 1)
        .read_to_end(&mut bytes)
        .ok()?;
    if bytes.len() as u64 > MAX_RECORD_BYTES {
        return None;
    }
    serde_json::from_slice(&bytes).ok()
}
