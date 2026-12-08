//! Writing a cache file: the one way kpa puts a file in its cache directory.
//! A cache holds what a front end needs to know about a database while it is
//! locked, and is written when the database unlocks: the SSH public keys
//! (`ssh::keys`) and the hashes of the passkeys (`passkeys`).
//!
//! The write is atomic and private to the user: a reader sees the whole old
//! file or the whole new one, and nobody else reads it. Depends on nothing else
//! in kpa.

use std::io::{self, Write as _};
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::Path;

/// Writes `contents` to `<dir>/<name>`, mode 0600, creating `dir` if it isn't
/// there. `name` is one file name. The bytes go to a sibling temp file
/// (`.<name>.tmp`, created with that mode and synced), which is then renamed
/// over the target, so a reader never sees a partial write.
pub fn write(dir: &Path, name: &str, contents: &[u8]) -> io::Result<()> {
    std::fs::create_dir_all(dir)?;
    let tmp_path = dir.join(format!(".{name}.tmp"));
    {
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp_path)?;
        file.write_all(contents)?;
        file.sync_all()?;
    }
    std::fs::rename(&tmp_path, dir.join(name))
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt as _;

    use super::*;

    fn mode_of(path: &Path) -> u32 {
        std::fs::metadata(path).expect("stat").permissions().mode() & 0o777
    }

    #[test]
    fn a_file_is_written_whole_with_mode_0600() {
        let dir = tempfile::tempdir().expect("tempdir");

        write(dir.path(), "personal", b"one\ntwo\n").expect("write");

        let path = dir.path().join("personal");
        assert_eq!(std::fs::read(&path).expect("read"), b"one\ntwo\n");
        assert_eq!(mode_of(&path), 0o600);
    }

    /// The directory is made, below ones that aren't there either.
    #[test]
    fn the_directory_is_created() {
        let dir = tempfile::tempdir().expect("tempdir");
        let cache = dir.path().join("kpa/ssh-keys");

        write(&cache, "work", b"x").expect("write");

        assert_eq!(std::fs::read(cache.join("work")).expect("read"), b"x");
    }

    /// A second write replaces the first whole, and leaves no temp file
    /// behind.
    #[test]
    fn a_second_write_replaces_the_first_and_leaves_no_temp_file() {
        let dir = tempfile::tempdir().expect("tempdir");
        write(dir.path(), "personal", b"a long first version\n").expect("first write");

        write(dir.path(), "personal", b"short\n").expect("second write");

        assert_eq!(
            std::fs::read(dir.path().join("personal")).expect("read"),
            b"short\n"
        );
        let mut names: Vec<_> = std::fs::read_dir(dir.path())
            .expect("read_dir")
            .map(|entry| entry.expect("entry").file_name())
            .collect();
        names.sort();
        assert_eq!(names, ["personal"]);
        assert_eq!(mode_of(&dir.path().join("personal")), 0o600);
    }

    /// An empty file is a file: "known, and empty" is not "no file".
    #[test]
    fn an_empty_write_makes_an_empty_file() {
        let dir = tempfile::tempdir().expect("tempdir");

        write(dir.path(), "personal", b"").expect("write");

        assert_eq!(
            std::fs::read(dir.path().join("personal")).expect("read"),
            b""
        );
    }

    /// A directory that can't be made is the caller's to log.
    #[test]
    fn a_directory_that_cannot_be_made_is_an_error() {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::write(dir.path().join("in-the-way"), b"a file").expect("write");

        assert!(write(&dir.path().join("in-the-way/cache"), "work", b"x").is_err());
    }
}
