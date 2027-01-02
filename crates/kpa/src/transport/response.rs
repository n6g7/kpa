//! Writing one response line, in a buffer that is wiped when it is dropped.

use std::io::Write;
use std::os::unix::net::UnixStream;
use std::time::Instant;

use serde::Serialize;
use zeroize::Zeroizing;

use super::deadline::write_all_by;

/// A `Write` that only counts, for sizing a buffer before filling it.
struct ByteCounter(usize);

impl Write for ByteCounter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0 += buf.len();
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Serialize `response` and send it, newline-terminated.
///
/// Serialized twice on purpose: once to measure (into the shared
/// [`ByteCounter`]), once into a zeroizing buffer allocated at exactly that
/// size. A response can hold a secret, or every entry's title, username and
/// URL, and a buffer that grows while being filled frees an unwiped copy at
/// each reallocation, and that copy would survive a lock.
///
/// A client that doesn't take the whole response by `deadline` loses the
/// rest of it.
pub(super) fn write_response(stream: &UnixStream, response: &impl Serialize, deadline: Instant) {
    let mut counter = ByteCounter(0);
    if serde_json::to_writer(&mut counter, response).is_err() {
        return;
    }
    let mut buf = Zeroizing::new(Vec::with_capacity(counter.0 + 1));
    if serde_json::to_writer(&mut *buf, response).is_err() {
        return;
    }
    buf.push(b'\n');
    let _ = write_all_by(stream, &buf, deadline);
}

#[cfg(test)]
mod tests {
    use std::io::Read;
    use std::time::Duration;

    use super::*;

    #[test]
    fn a_response_is_one_json_line() {
        let (ours, mut theirs) = UnixStream::pair().expect("socket pair");
        write_response(
            &ours,
            &serde_json::json!({"ok": true}),
            Instant::now() + Duration::from_secs(5),
        );
        drop(ours);
        let mut line = String::new();
        theirs.read_to_string(&mut line).expect("read");
        assert_eq!(line, "{\"ok\":true}\n");
    }
}
