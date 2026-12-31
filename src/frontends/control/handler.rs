//! What the control socket does with each request the transport hands it:
//! decode it, answer it through [`Api`], and log what changed. The
//! connection, its limits and the response's write are the
//! [`transport`](crate::transport)'s.

use super::Api;
use super::proto::{self, DecodeError, ProtocolError, Response};
use crate::authn::Requester;
use crate::authz;
use crate::log;
use crate::prompt::Terminal;
use crate::transport::{Departure, Handler, PassedDescriptor};

impl Handler for Api {
    type Response = Response;

    /// A request that comes with a descriptor is `malformed_request` unless
    /// the descriptor is a terminal, which the requester can then be asked on.
    fn answer(
        &self,
        line: &[u8],
        requester: &Requester,
        descriptor: Option<PassedDescriptor<'_>>,
        _: &Departure<'_>,
    ) -> Response {
        log::debug(format_args!(
            "connection from {}",
            if authz::on_desktop(requester, &self.display.get()) {
                "the desktop"
            } else {
                "outside the desktop"
            }
        ));
        let response = match descriptor {
            None => respond(self, line, requester),
            Some(PassedDescriptor {
                descriptor,
                connection,
            }) => match Terminal::new(descriptor, connection) {
                Ok(terminal) => {
                    let requester = Requester {
                        terminal: Some(terminal),
                        ..requester.clone()
                    };
                    respond(self, line, &requester)
                }
                Err(err) => {
                    log::debug(format_args!("the descriptor sent with a request: {err}"));
                    Response::Protocol(ProtocolError::MalformedRequest)
                }
            },
        };
        // Log first: once a client has seen the response, the operation is
        // already in the log. (Logging after the write lets a client that
        // reads the log right after its reply, as the tests do, miss the line.)
        log_response(&response);
        response
    }

    fn malformed(&self) -> Response {
        let response = Response::Protocol(ProtocolError::MalformedRequest);
        log_response(&response);
        response
    }
}

/// Log the operations that change what the daemon is holding, one line per
/// event on stderr (see `crate::log`), for whatever is supervising the
/// daemon to collect. Successes are `info`; a failed or refused request is
/// `warn`.
///
/// **Reads are deliberately silent.** `status` and `list` change nothing,
/// and `list` in particular carries entry titles and usernames — a log is
/// the last place that should accumulate, since it outlives the unlocked
/// session that produced it and lands somewhere far less guarded than the
/// socket did. What gets logged is that an operation happened and to which
/// database. The one piece of database content that does appear is the title
/// of the entry a `copy` took a field from: a record of which secret left
/// is the point of logging a copy. Never a secret, and never a title the
/// user marked protected.
///
/// Failures are logged too, not just successes: a failed `unlock` is the
/// event most worth having a record of.
fn log_response(response: &Response) {
    match response {
        // Success is logged by the core, and only when a database
        // was actually opened.
        Response::Unlock(Ok(_)) => {}
        Response::Unlock(Err(err)) => log::warn(format_args!("unlock failed: {err:?}")),

        Response::Lock(Ok(Some(db))) => log::info(format_args!("locked {db:?}")),
        Response::Lock(Ok(None)) => log::info(format_args!("locked every database")),
        Response::Lock(Err(err)) => log::warn(format_args!("lock failed: {err:?}")),

        Response::Protocol(err) => log::warn(format_args!("rejected request: {err:?}")),

        // Success is logged by the handler, which knows the entry's title
        // and the database; the response carries neither.
        Response::Copy(Ok(_)) => {}
        Response::Copy(Err(err)) => log::warn(format_args!("copy failed: {err:?}")),

        // Success is logged by the handler.
        Response::SshApprove(Ok(())) => {}
        Response::SshApprove(Err(err)) => log::warn(format_args!("ssh approve failed: {err:?}")),

        // Listed above rather than caught by a `_` arm on purpose: adding
        // an op should be a decision about whether it belongs in the log,
        // not something a wildcard answers silently. `ssh_keys` and
        // `passkeys` carry entry titles, which stay out of the log like
        // `list`'s, and `passkeys` site ids and account names.
        Response::Status { .. }
        | Response::List(_)
        | Response::SshKeys(_)
        | Response::Passkeys(_)
        | Response::Icons(_)
        | Response::SshPending(_)
        | Response::SshGrants(_) => {}
    }
}

/// The response to the request on `line`, from `requester`.
fn respond(api: &Api, line: &[u8], requester: &Requester) -> Response {
    match std::str::from_utf8(line).map(proto::decode_request) {
        Ok(Ok(request)) => api.handle(&request, requester),
        Ok(Err(DecodeError::VersionMismatch(client_v))) => {
            Response::Protocol(ProtocolError::VersionMismatch { client_v })
        }
        Ok(Err(DecodeError::MalformedRequest)) | Err(_) => {
            Response::Protocol(ProtocolError::MalformedRequest)
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::os::fd::AsFd;
    use std::os::unix::net::UnixStream;

    use super::super::testing::{fixture_with, serve};
    use super::*;
    use crate::prompt::testing::pty;
    use crate::socket;

    /// Send `request` bytes to a control socket and return whatever it
    /// replies.
    fn exchange(request: &[u8]) -> String {
        // The handler may stop reading early (at the size cap) and reply; a
        // write error from that is expected, not a failure.
        exchange_with(|mut ours| {
            let _ = ours.write_all(request);
        })
    }

    /// Like `exchange`, with `send` putting whatever it likes on the
    /// requester's end of the connection.
    fn exchange_with(send: impl FnOnce(&UnixStream)) -> String {
        let fx = fixture_with(&[], "");
        let (_dir, socket) = serve(&fx, false);
        let ours = UnixStream::connect(socket).expect("connect");
        send(&ours);
        let _ = ours.shutdown(std::net::Shutdown::Write);
        let mut reply = String::new();
        let _ = (&ours).read_to_string(&mut reply);
        reply
    }

    #[test]
    fn an_unterminated_oversized_request_is_refused_not_buffered() {
        let reply = exchange(&vec![b'a'; 1 << 20]);
        assert!(reply.contains("malformed_request"), "got {reply:?}");
    }

    #[test]
    fn a_non_utf8_request_gets_an_answer() {
        let reply = exchange(b"\xff\xfe\n");
        assert!(reply.contains("malformed_request"), "got {reply:?}");
    }

    /// A request line carrying `fields`, at the protocol version this
    /// build speaks.
    fn line(fields: &str) -> Vec<u8> {
        format!("{{\"v\":{},{fields}}}\n", proto::VERSION).into_bytes()
    }

    fn status() -> Vec<u8> {
        line("\"op\":\"status\"")
    }

    #[test]
    fn a_request_may_come_with_a_terminal() {
        let (_master, slave) = pty();

        let reply = exchange_with(|ours| {
            socket::send_with_fd(ours, &status(), Some(slave.as_fd())).expect("send");
        });

        assert!(reply.contains("\"ok\":true"), "got {reply:?}");
    }

    #[test]
    fn a_request_with_a_descriptor_that_is_not_a_terminal_is_refused() {
        let (not_a_terminal, _other) = UnixStream::pair().expect("socket pair");

        let reply = exchange_with(|ours| {
            socket::send_with_fd(ours, &status(), Some(not_a_terminal.as_fd())).expect("send");
        });

        assert!(reply.contains("malformed_request"), "got {reply:?}");
    }

    #[test]
    fn a_request_with_more_than_one_descriptor_is_refused() {
        let (_first_master, first) = pty();
        let (_second_master, second) = pty();

        // In one message, and in two.
        let together = exchange_with(|ours| {
            socket::send_with_fds(ours, &status(), &[first.as_fd(), second.as_fd()]);
        });
        let apart = exchange_with(|ours| {
            let status = status();
            let (start, end) = status.split_at(8);
            socket::send_with_fd(ours, start, Some(first.as_fd())).expect("send");
            socket::send_with_fd(ours, end, Some(second.as_fd())).expect("send");
        });

        for reply in [together, apart] {
            assert!(reply.contains("malformed_request"), "got {reply:?}");
        }
    }

    #[test]
    fn a_valid_request_is_still_answered() {
        let reply = exchange(&status());
        assert_eq!(
            reply,
            format!(
                "{{\"v\":{},\"ok\":true,\"databases\":[],\"version\":{:?},\"can_copy\":false}}\n",
                proto::VERSION,
                crate::VERSION
            )
        );
    }
}
