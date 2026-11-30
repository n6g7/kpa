#![no_main]

use libfuzzer_sys::fuzz_target;

// Exercises the native messaging host's frame reader
// (`kpa::frontends::browser::host`) through the relay that drives it: a
// browser's stdin as arbitrary bytes, read as 32-bit lengths and bodies, with
// no browser socket to relay to, so each frame it reads is answered
// `daemon_unreachable`. Arbitrary bytes must only ever end the run or be
// answered, never panic, hang or allocate more than a frame is allowed.
fuzz_target!(|data: &[u8]| {
    let mut output = Vec::new();
    kpa::frontends::browser::host::run(data, &mut output, None)
        .expect("a slice and a Vec don't fail");
});
