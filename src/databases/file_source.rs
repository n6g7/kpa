//! The source behind a path: a database file or a keyfile on disk.

use std::fs::{File, OpenOptions};
use std::io::Read;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use zeroize::Zeroizing;

use super::source::{Metadata, Source, SourceError};

/// A file read the way kpa reads every file, with its `stat` as metadata.
pub(super) struct FileSource {
    path: PathBuf,
}

impl FileSource {
    pub(super) fn new(path: PathBuf) -> FileSource {
        FileSource { path }
    }
}

impl Source for FileSource {
    /// Reads regular files only, up to `limit`: the path is opened without
    /// blocking and checked before anything is read, so a FIFO, a device or
    /// an oversized file is refused without holding the caller or memory.
    /// The descriptor is closed when the read returns.
    fn read(&self, limit: u64) -> Result<Zeroizing<Vec<u8>>, SourceError> {
        let mut file = open_regular(&self.path, limit)?;
        read_bounded(&mut file, limit)
    }

    /// The file's `stat`, which follows symlinks the way [`Source::read`]
    /// does: `(dev, ino, size, mtime, ctime)`, with nanosecond precision on
    /// both times. A replaced, resized or touched file differs from it.
    fn metadata(&self) -> Result<Metadata, SourceError> {
        let meta = std::fs::metadata(&self.path).map_err(from_io)?;
        let mut identity = Vec::with_capacity(32);
        identity.extend(meta.dev().to_le_bytes());
        identity.extend(meta.ino().to_le_bytes());
        identity.extend(meta.ctime().to_le_bytes());
        identity.extend(meta.ctime_nsec().to_le_bytes());
        Ok(Metadata {
            size: meta.size(),
            modified: Some(
                i128::from(meta.mtime()) * 1_000_000_000 + i128::from(meta.mtime_nsec()),
            ),
            identity,
        })
    }
}

fn from_io(err: std::io::Error) -> SourceError {
    if err.kind() == std::io::ErrorKind::NotFound {
        SourceError::NotFound
    } else {
        SourceError::Io(err)
    }
}

/// Opens `path` for reading, as a regular file of at most `limit` bytes.
///
/// The open is non-blocking, so a FIFO at the path doesn't hold the caller
/// (and the database's unlock claim with it) until some writer turns up:
/// it opens at once, and the `fstat` that follows refuses it, as it does a
/// device or a directory. `O_NOCTTY` keeps a terminal device at the path
/// from becoming the daemon's controlling terminal, whose hangup would
/// signal it. A symlink is followed.
fn open_regular(path: &Path, limit: u64) -> Result<File, SourceError> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY)
        .open(path)
        .map_err(from_io)?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(SourceError::NotRegular);
    }
    if meta.len() > limit {
        return Err(SourceError::TooLarge);
    }
    Ok(file)
}

/// Reads the rest of `file`, which [`open_regular`] vetted, holding no more
/// than `limit`: the read stops one byte past it, so a file that grew since
/// the `fstat`, or lies about its size, is refused instead of read to its
/// end. The buffer starts at the file's size, so a read that doesn't grow the
/// file never reallocates (and leaves no stray copy behind), and it wipes
/// itself on every exit, a failed read included: what is read can be a
/// keyfile.
fn read_bounded(file: &mut File, limit: u64) -> Result<Zeroizing<Vec<u8>>, SourceError> {
    let size = usize::try_from(file.metadata()?.len().min(limit)).unwrap_or(0);
    let mut data = Zeroizing::new(Vec::with_capacity(size));
    file.by_ref().take(limit + 1).read_to_end(&mut data)?;
    if data.len() as u64 > limit {
        return Err(SourceError::TooLarge);
    }
    Ok(data)
}

/// The freshness check over files, one property at a time. Each test changes
/// one property of a temp file and checks that the guard reacts. The contents
/// are arbitrary bytes: the check is about the file, not its KDBX structure.
/// The same checks run end to end against the daemon in `tests/control.rs`.
#[cfg(test)]
mod tests {
    use std::fs::{self, File};
    use std::path::{Path, PathBuf};
    use std::time::{Duration, SystemTime};

    use super::super::file::{Stamp, is_unchanged};
    use super::{FileSource, Source, SourceError};

    const BYTES: &[u8] = b"0123456789";

    fn set_mtime(path: &Path, time: SystemTime) {
        File::options()
            .write(true)
            .open(path)
            .expect("failed to open for set_modified")
            .set_modified(time)
            .expect("failed to set mtime");
    }

    /// File timestamps come from a coarse kernel clock, so a change made in
    /// the same tick as the previous one would not move ctime. Wait one tick.
    fn tick() {
        std::thread::sleep(Duration::from_millis(20));
    }

    fn baseline() -> (tempfile::TempDir, PathBuf, FileSource, Stamp, SystemTime) {
        let dir = tempfile::tempdir().expect("failed to create tempdir");
        let path = dir.path().join("database.kdbx");
        fs::write(&path, BYTES).expect("failed to write file");
        let source = FileSource::new(path.clone());
        let stamp = Stamp::of(&source).expect("failed to read file");
        let mtime = fs::metadata(&path).unwrap().modified().unwrap();
        assert!(
            is_unchanged(&source, &stamp),
            "a file must match its own stamp"
        );
        (dir, path, source, stamp, mtime)
    }

    #[test]
    fn size_change_is_detected() {
        let (_dir, path, source, stamp, _) = baseline();
        fs::write(&path, b"0123456789abc").unwrap();

        assert_ne!(source.metadata().unwrap().size, BYTES.len() as u64);
        assert!(!is_unchanged(&source, &stamp));
    }

    #[test]
    fn mtime_change_is_detected() {
        let (_dir, path, source, stamp, mtime) = baseline();
        let before = source.metadata().unwrap();
        set_mtime(&path, mtime + Duration::from_secs(3600));

        assert_ne!(source.metadata().unwrap().modified, before.modified);
        assert!(!is_unchanged(&source, &stamp));
    }

    /// Same size, same inode, and mtime restored to its exact value after a
    /// content change. Only ctime moves, which is what the ctime in the
    /// metadata is for.
    #[test]
    fn restored_mtime_is_caught_by_ctime() {
        let (_dir, path, source, stamp, mtime) = baseline();
        let before = source.metadata().unwrap();
        tick();
        let mut changed = BYTES.to_vec();
        *changed.last_mut().unwrap() = b'X';
        fs::write(&path, &changed).unwrap();
        tick();
        set_mtime(&path, mtime);

        let now = source.metadata().unwrap();
        assert_eq!(now.size, before.size);
        assert_eq!(now.modified, before.modified);
        assert_ne!(
            now.identity, before.identity,
            "ctime must move even when mtime is restored"
        );
        assert!(!is_unchanged(&source, &stamp));
    }

    /// A replacement file with the same size and content, and the original
    /// mtime restored. The old inode is held open so the new file cannot
    /// reuse its number.
    #[test]
    fn replaced_inode_is_detected() {
        let (dir, path, source, stamp, mtime) = baseline();
        let before = source.metadata().unwrap();
        let _old_inode_held_open = File::open(&path).unwrap();

        let replacement = dir.path().join("database.kdbx.new");
        fs::write(&replacement, BYTES).unwrap();
        set_mtime(&replacement, mtime);
        fs::rename(&replacement, &path).unwrap();

        assert_ne!(source.metadata().unwrap().identity, before.identity);
        assert!(!is_unchanged(&source, &stamp));
    }

    #[test]
    fn a_missing_file_counts_as_changed() {
        let (_dir, path, source, stamp, _) = baseline();
        fs::remove_file(&path).unwrap();

        assert!(matches!(source.metadata(), Err(SourceError::NotFound)));
        assert!(!is_unchanged(&source, &stamp));
    }

    /// A file above the ceiling it is read under is refused, and a directory
    /// is not a regular file.
    #[test]
    fn a_file_over_the_ceiling_or_not_regular_is_refused() {
        let (dir, _path, source, _, _) = baseline();

        assert!(matches!(
            source.read(BYTES.len() as u64 - 1),
            Err(SourceError::TooLarge)
        ));
        assert_eq!(&source.read(BYTES.len() as u64).unwrap()[..], BYTES);
        let directory = FileSource::new(dir.path().to_path_buf());
        assert!(matches!(
            directory.read(1 << 20),
            Err(SourceError::NotRegular)
        ));
    }
}
