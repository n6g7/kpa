//! Reading one request line off a connection, bounded in size and in time.

use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::time::Instant;

use super::deadline::readable_by;
use crate::socket::{self, Received};

/// Longest request line accepted, and the size of the buffer each one is
/// read into. A request names a database or an entry, a few hundred bytes at
/// most, so this is far more than any needs: it bounds what a client can
/// make the daemon hold.
pub(super) const MAX_REQUEST_LEN: usize = 64 * 1024;

/// What `read_request` found on the socket.
pub(super) enum RequestLine {
    /// The client closed the connection without sending anything.
    Closed,
    /// `MAX_REQUEST_LEN` bytes with no newline among them.
    TooLong,
    /// The line's length, newline excluded, and the file descriptor that
    /// came with it, if one did. A client that closes its end without a
    /// newline has still sent a line.
    Line { len: usize, fd: Option<OwnedFd> },
    /// More than one file descriptor came with the request. A request
    /// carries at most one.
    TooManyFds,
}

/// Read one request line into `buf`, which never grows, and the file
/// descriptor sent with it if there is one. The line has until `deadline`
/// to arrive in full; past it, the read fails with `TimedOut`.
///
/// Read straight from the socket rather than through a `BufReader`, which
/// can't receive the descriptor that comes with the line. Whatever is read
/// past the newline lands in `buf` too, and is ignored: a connection carries
/// one request.
pub(super) fn read_request(
    stream: &UnixStream,
    buf: &mut [u8],
    deadline: Instant,
) -> std::io::Result<RequestLine> {
    let mut len = 0;
    let mut fd = None;
    loop {
        if len == buf.len() {
            return Ok(RequestLine::TooLong);
        }
        readable_by(stream, deadline)?;
        let received = match socket::recv_with_fd(stream, &mut buf[len..]) {
            Ok(received) => received,
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        };
        let Received::Data {
            len: n,
            fd: arrived,
        } = received
        else {
            return Ok(RequestLine::TooManyFds);
        };
        if fd.is_some() && arrived.is_some() {
            return Ok(RequestLine::TooManyFds);
        }
        fd = fd.or(arrived);
        if n == 0 {
            return Ok(if len == 0 {
                RequestLine::Closed
            } else {
                RequestLine::Line { len, fd }
            });
        }
        if let Some(newline) = buf[len..len + n].iter().position(|&byte| byte == b'\n') {
            return Ok(RequestLine::Line {
                len: len + newline,
                fd,
            });
        }
        len += n;
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write;
    use std::thread;
    use std::time::Duration;

    use super::*;

    /// Runs `read_request` on a socket pair whose other end writes
    /// `pieces` a moment apart, so each tends to arrive as its own read.
    fn read_written(pieces: &[&[u8]], buf_len: usize) -> (std::io::Result<RequestLine>, Vec<u8>) {
        let (mut ours, theirs) = UnixStream::pair().expect("socket pair");
        let mut buf = vec![0u8; buf_len];
        let read = thread::scope(|scope| {
            scope.spawn(move || {
                for piece in pieces {
                    let _ = ours.write_all(piece);
                    thread::sleep(Duration::from_millis(20));
                }
            });
            read_request(&theirs, &mut buf, Instant::now() + Duration::from_secs(5))
        });
        (read, buf)
    }

    #[test]
    fn read_request_stops_at_the_first_newline() {
        let request = b"{\"v\":1,\"op\":\"status\"}\n";
        let (first, second) = request.split_at(8);
        let mut then = second.to_vec();
        then.extend_from_slice(b"rest\n");
        let (read, buf) = read_written(&[first, &then], 64);
        let Ok(RequestLine::Line { len, .. }) = read else {
            panic!("expected a line");
        };
        assert_eq!(&buf[..len], &request[..request.len() - 1]);
    }

    #[test]
    fn read_request_accepts_a_newline_in_the_last_byte_and_no_further() {
        let (read, _) = read_written(&[b"abc\n"], 4);
        assert!(matches!(read, Ok(RequestLine::Line { len: 3, .. })));
        let (read, _) = read_written(&[b"abcd\n"], 4);
        assert!(matches!(read, Ok(RequestLine::TooLong)));
    }

    #[test]
    fn read_request_takes_an_unterminated_line_at_eof() {
        let (read, _) = read_written(&[b"abc"], 64);
        assert!(matches!(read, Ok(RequestLine::Line { len: 3, .. })));
        let (read, _) = read_written(&[], 64);
        assert!(matches!(read, Ok(RequestLine::Closed)));
    }
}
