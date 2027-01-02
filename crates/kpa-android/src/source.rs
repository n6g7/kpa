//! The document source: a database, or a keyfile, that the user picked with
//! the system's document picker, read through a callback into Kotlin
//! (`docs/android.md` § 4.2).
//!
//! The content resolver is reachable only through the JVM, so Kotlin opens the
//! document, read-only, through the grant the picker gave and hands Rust the
//! descriptor. Rust reads it here, under the core's ceiling, and closes it
//! before anything is derived from it: the bytes never pass through the JVM.

use std::fs::File;
use std::io::Read;
use std::os::fd::{FromRawFd, OwnedFd, RawFd};
use std::sync::Arc;

use kpa_core::databases::{Metadata, Source, SourceError};
use zeroize::Zeroizing;

/// What Kotlin does for the document source: the two questions the system's
/// content resolver answers. A document is named by the URI string the picker
/// returned.
#[uniffi::export(with_foreign)]
pub trait Documents: Send + Sync {
    /// Opens `document` read-only and gives up the descriptor to the caller,
    /// which reads it and closes it (`ParcelFileDescriptor.detachFd`).
    fn open(&self, document: String) -> Result<i32, DocumentError>;

    /// What the provider says of `document` without a read.
    fn metadata(&self, document: String) -> Result<DocumentMetadata, DocumentError>;
}

/// Why the provider could not open, or describe, a document. None carries the
/// provider's text.
#[derive(Debug, uniffi::Error, thiserror::Error)]
pub enum DocumentError {
    /// The app holds no grant to the document: the provider, or the user,
    /// revoked it.
    #[error("no grant to the document")]
    GrantLost,
    /// The provider has no such document.
    #[error("no such document")]
    NotFound,
    /// Anything else: the provider failed, or didn't answer.
    #[error("the provider failed")]
    Failed,
}

impl From<uniffi::UnexpectedUniFFICallbackError> for DocumentError {
    fn from(_: uniffi::UnexpectedUniFFICallbackError) -> DocumentError {
        DocumentError::Failed
    }
}

/// A provider's columns for a document, as `OpenableColumns.SIZE` and
/// `COLUMN_LAST_MODIFIED` give them.
#[derive(Debug, uniffi::Record)]
pub struct DocumentMetadata {
    /// `None` when the provider doesn't know: the digest then decides.
    pub size: Option<u64>,
    /// Milliseconds since the Unix epoch, `None` when the provider gives no
    /// time (or gives 0, which providers use for "unknown").
    pub modified_millis: Option<i64>,
}

/// One document, read through [`Documents`].
pub struct DocumentSource {
    documents: Arc<dyn Documents>,
    document: String,
}

impl DocumentSource {
    pub fn new(documents: Arc<dyn Documents>, document: String) -> DocumentSource {
        DocumentSource {
            documents,
            document,
        }
    }
}

fn from_provider(err: DocumentError) -> SourceError {
    match err {
        // Both leave the user the same remedy: pick the file again.
        DocumentError::GrantLost | DocumentError::NotFound => SourceError::NotFound,
        DocumentError::Failed => SourceError::Io(std::io::Error::other("document provider")),
    }
}

impl Source for DocumentSource {
    fn read(&self, limit: u64) -> Result<Zeroizing<Vec<u8>>, SourceError> {
        let fd = self
            .documents
            .open(self.document.clone())
            .map_err(from_provider)?;
        // A descriptor Kotlin detached is ours alone, which a negative one
        // can't be.
        if fd < 0 {
            return Err(SourceError::Io(std::io::Error::other("no descriptor")));
        }
        // SAFETY: `Documents::open` hands over a descriptor it detached from
        // its `ParcelFileDescriptor`, so nothing else closes it, and it is
        // not used elsewhere: this is its only owner.
        let mut file = File::from(unsafe { OwnedFd::from_raw_fd(RawFd::from(fd)) });
        read_bounded(&mut file, limit)
    }

    fn metadata(&self) -> Result<Metadata, SourceError> {
        let provided = self
            .documents
            .metadata(self.document.clone())
            .map_err(from_provider)?;
        Ok(Metadata {
            size: provided.size.unwrap_or(0),
            modified: provided
                .modified_millis
                .filter(|millis| *millis > 0)
                .map(|millis| i128::from(millis) * 1_000_000),
            identity: Vec::new(),
        })
    }
}

/// Reads `file` whole, holding no more than `limit`: a regular file larger
/// than it is refused before a read, and a stream that can't say its size
/// stops one byte past it. The buffer wipes itself on every exit, since what
/// is read can be a keyfile.
fn read_bounded(file: &mut File, limit: u64) -> Result<Zeroizing<Vec<u8>>, SourceError> {
    let meta = file.metadata()?;
    let known = if meta.is_file() {
        Some(meta.len())
    } else {
        None
    };
    if known.is_some_and(|size| size > limit) {
        return Err(SourceError::TooLarge);
    }
    let capacity = usize::try_from(known.unwrap_or(0).min(limit)).unwrap_or(0);
    let mut data = Zeroizing::new(Vec::with_capacity(capacity));
    let mut chunk = Zeroizing::new([0u8; 8192]);
    let mut reader = file.by_ref().take(limit + 1);
    loop {
        let read = reader.read(&mut chunk[..])?;
        if read == 0 {
            break;
        }
        if data.capacity() - data.len() < read {
            // Grown by hand: `Vec` frees the buffer it leaves without
            // wiping it, and what is read can be a keyfile.
            let wanted = (data.len() + read).max(data.capacity().saturating_mul(2));
            let mut bigger = Zeroizing::new(Vec::with_capacity(wanted));
            bigger.extend_from_slice(&data);
            data = bigger;
        }
        data.extend_from_slice(&chunk[..read]);
    }
    if data.len() as u64 > limit {
        return Err(SourceError::TooLarge);
    }
    Ok(data)
}

#[cfg(test)]
pub(crate) mod testing {
    //! A fake [`Documents`] over in-memory documents, for the tests of this
    //! crate.

    use std::collections::HashMap;
    use std::io::{Seek, Write};
    use std::os::fd::IntoRawFd;
    use std::sync::Mutex;

    use super::*;

    #[derive(Clone)]
    enum Served {
        Bytes(Vec<u8>),
        Revoked,
        Missing,
    }

    struct Document {
        served: Served,
        modified_millis: Option<i64>,
        stamp: u32,
    }

    /// Documents a test adds, replaces, changes and revokes.
    #[derive(Default)]
    pub(crate) struct FakeDocuments {
        documents: Mutex<HashMap<String, Document>>,
    }

    impl FakeDocuments {
        pub(crate) fn put(&self, uri: &str, bytes: &[u8]) {
            self.documents.lock().unwrap().insert(
                uri.to_string(),
                Document {
                    served: Served::Bytes(bytes.to_vec()),
                    modified_millis: Some(1_000),
                    stamp: 0,
                },
            );
        }

        /// New bytes for `uri`, with a later time.
        pub(crate) fn replace(&self, uri: &str, bytes: &[u8]) {
            let mut documents = self.documents.lock().unwrap();
            let document = documents.get_mut(uri).expect("a document");
            document.served = Served::Bytes(bytes.to_vec());
            document.stamp += 1;
            document.modified_millis = Some(1_000 + i64::from(document.stamp));
        }

        pub(crate) fn without_time(&self, uri: &str) {
            self.documents
                .lock()
                .unwrap()
                .get_mut(uri)
                .expect("a document")
                .modified_millis = None;
        }

        pub(crate) fn revoke(&self, uri: &str) {
            self.set(uri, Served::Revoked);
        }

        pub(crate) fn delete(&self, uri: &str) {
            self.set(uri, Served::Missing);
        }

        fn set(&self, uri: &str, served: Served) {
            self.documents
                .lock()
                .unwrap()
                .get_mut(uri)
                .expect("a document")
                .served = served;
        }
    }

    impl Documents for FakeDocuments {
        fn open(&self, document: String) -> Result<i32, DocumentError> {
            let documents = self.documents.lock().unwrap();
            match documents.get(&document).map(|d| &d.served) {
                Some(Served::Bytes(bytes)) => {
                    let mut file = tempfile::tempfile().expect("temp file");
                    file.write_all(bytes).expect("write");
                    file.rewind().expect("rewind");
                    Ok(file.into_raw_fd())
                }
                Some(Served::Revoked) => Err(DocumentError::GrantLost),
                Some(Served::Missing) | None => Err(DocumentError::NotFound),
            }
        }

        fn metadata(&self, document: String) -> Result<DocumentMetadata, DocumentError> {
            let documents = self.documents.lock().unwrap();
            let found = documents.get(&document).ok_or(DocumentError::NotFound)?;
            match &found.served {
                Served::Bytes(bytes) => Ok(DocumentMetadata {
                    size: Some(bytes.len() as u64),
                    modified_millis: found.modified_millis,
                }),
                Served::Revoked => Err(DocumentError::GrantLost),
                Served::Missing => Err(DocumentError::NotFound),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::testing::FakeDocuments;
    use super::*;

    fn source(documents: &Arc<FakeDocuments>, uri: &str) -> DocumentSource {
        DocumentSource::new(documents.clone(), uri.to_string())
    }

    #[test]
    fn reads_the_whole_document_and_says_its_size_and_time() {
        let documents = Arc::new(FakeDocuments::default());
        documents.put("content://a", b"hello");
        let source = source(&documents, "content://a");

        assert_eq!(&source.read(16).unwrap()[..], b"hello");
        let metadata = source.metadata().unwrap();
        assert_eq!(metadata.size, 5);
        assert_eq!(metadata.modified, Some(1_000_000_000));
    }

    #[test]
    fn a_document_above_the_ceiling_is_refused() {
        let documents = Arc::new(FakeDocuments::default());
        documents.put("content://a", &[7; 17]);
        assert!(matches!(
            source(&documents, "content://a").read(16),
            Err(SourceError::TooLarge)
        ));
        documents.put("content://a", &[7; 16]);
        assert_eq!(
            source(&documents, "content://a").read(16).unwrap().len(),
            16
        );
    }

    #[test]
    fn a_stream_is_read_whole_and_bounded() {
        // A pipe has no size to read ahead, so the buffer grows as it reads.
        for (len, limit, ok) in [
            (100_000usize, 200_000u64, true),
            (100_000, 99_999, false),
            (0, 10, true),
        ] {
            let (reader, mut writer) = std::io::pipe().unwrap();
            let bytes = vec![7u8; len];
            let feeder = std::thread::spawn(move || {
                use std::io::Write;
                let _ = writer.write_all(&bytes);
            });
            let mut file = File::from(OwnedFd::from(reader));
            let result = read_bounded(&mut file, limit);
            feeder.join().unwrap();
            match (ok, result) {
                (true, Ok(data)) => assert_eq!(data.len(), len),
                (false, Err(SourceError::TooLarge)) => {}
                (_, other) => panic!("{len} under {limit}: {other:?}"),
            }
        }
    }

    #[test]
    fn a_lost_grant_and_a_missing_document_are_not_found() {
        let documents = Arc::new(FakeDocuments::default());
        documents.put("content://a", b"x");
        documents.put("content://b", b"x");
        documents.revoke("content://a");
        documents.delete("content://b");
        for uri in ["content://a", "content://b", "content://never"] {
            let source = source(&documents, uri);
            assert!(matches!(source.read(16), Err(SourceError::NotFound)));
            assert!(matches!(source.metadata(), Err(SourceError::NotFound)));
        }
    }

    #[test]
    fn a_provider_with_no_time_says_none_and_a_change_still_shows_in_the_size() {
        let documents = Arc::new(FakeDocuments::default());
        documents.put("content://a", b"one");
        documents.without_time("content://a");
        let source = source(&documents, "content://a");
        let before = source.metadata().unwrap();
        assert_eq!(before.modified, None);

        documents.replace("content://a", b"three");
        documents.without_time("content://a");
        assert_ne!(source.metadata().unwrap(), before);
    }

    #[test]
    fn a_replaced_document_has_other_metadata() {
        let documents = Arc::new(FakeDocuments::default());
        documents.put("content://a", b"same size");
        let source = source(&documents, "content://a");
        let before = source.metadata().unwrap();
        documents.replace("content://a", b"same sizz");
        assert_ne!(source.metadata().unwrap(), before);
    }
}
