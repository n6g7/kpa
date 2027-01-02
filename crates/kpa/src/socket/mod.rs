//! The daemon's Unix socket on disk: [`bind_socket`], which makes sure that
//! only its owner can ever connect, and sending and receiving a request with
//! a file descriptor attached ([`send_with_fd`], [`recv_with_fd`]).
//!
//! The bind is POSIX and shared. Receiving a descriptor close-on-exec is
//! the OS's: `fd.rs` has the API and `linux.rs` the Linux way.

mod bind;
mod fd;

pub use bind::bind_socket;
#[cfg(test)]
pub(crate) use fd::send_with_fds;
pub use fd::{Received, recv_with_fd, send_with_fd};
