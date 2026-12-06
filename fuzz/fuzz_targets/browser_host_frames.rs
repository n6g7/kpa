#![no_main]

use std::io::Write as _;

use libfuzzer_sys::fuzz_target;

// Exercises the native messaging host's frame reader
// (`kpa::frontends::browser::host`) through the relay that drives it: a
// browser's stdin as arbitrary bytes, read as 32-bit lengths and bodies, with
// no browser socket to relay to, so each frame it reads is answered
// `daemon_unreachable`. Arbitrary bytes must only ever end the run or be
// answered, never panic, hang or allocate more than a frame is allowed.
//
// The relay reads a descriptor, as the browser's stdin is one, so the bytes
// go through a pipe. The browser writes as the host reads, since a pipe holds
// less than an input can, and hangs up once it has written them all.
fuzz_target!(|data: &[u8]| {
    let (stdin, mut browser) = std::io::pipe().expect("a pipe");
    let mut output = Vec::new();
    std::thread::scope(|scope| {
        scope.spawn(move || {
            let _ = browser.write_all(data);
        });
        kpa::frontends::browser::host::run(stdin, &mut output, None)
            .expect("a pipe and a Vec don't fail");
    });
});
