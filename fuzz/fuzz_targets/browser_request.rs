#![no_main]

use libfuzzer_sys::fuzz_target;

// Exercises the decode path the browser socket runs on a request line once
// it's off the socket (`kpa::frontends::browser`): a UTF-8 check, then
// `decode_request`, which reads `v`, the `op` and the fields the request
// names: an origin, parsed as a URL, and a passkey sign-in's challenge and
// credential ids, parsed as base64url. Arbitrary bytes must only ever produce
// an `Err` or a request, never a panic or an unbounded hang.
//
// The socket's request-size cap lives at the read layer, above this
// function, and only makes a line shorter before it reaches
// `decode_request`, so it is out of scope for this target.
fuzz_target!(|data: &[u8]| {
    if let Ok(line) = std::str::from_utf8(data) {
        let _ = kpa::frontends::browser::proto::decode_request(line);
    }
});
