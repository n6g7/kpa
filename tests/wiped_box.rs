//! `WipedBox` zeroes its whole block before freeing it. A global allocator
//! looks at each block of a watched size as it is freed, so the check does
//! not depend on where the allocator places anything.

mod common;

use std::alloc::{GlobalAlloc, Layout, System};
use std::mem::size_of;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use kpa::ssh::keys;
use kpa::ssh::wiped::WipedBox;
use ssh_key::PrivateKey;

/// The size of blocks to look at, 0 for none.
static WATCHED: AtomicUsize = AtomicUsize::new(0);
/// Whether a watched block was freed holding a nonzero byte.
static DIRTY: AtomicBool = AtomicBool::new(false);
/// How many watched blocks were freed.
static FREED: AtomicUsize = AtomicUsize::new(0);

struct Watching;

// SAFETY: every method forwards to `System`; `dealloc` only reads the block
// first and does not allocate.
unsafe impl GlobalAlloc for Watching {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        if layout.size() == WATCHED.load(Ordering::SeqCst) {
            FREED.fetch_add(1, Ordering::SeqCst);
            // SAFETY: the block is `layout.size()` bytes and still allocated.
            let block = unsafe { std::slice::from_raw_parts(ptr, layout.size()) };
            if block.iter().any(|&byte| byte != 0) {
                DIRTY.store(true, Ordering::SeqCst);
            }
        }
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: Watching = Watching;

/// Whether a block of `size` bytes freed by `free` held a nonzero byte, and
/// how many such blocks were freed.
fn freed_dirty(size: usize, free: impl FnOnce()) -> (bool, usize) {
    DIRTY.store(false, Ordering::SeqCst);
    FREED.store(0, Ordering::SeqCst);
    WATCHED.store(size, Ordering::SeqCst);
    free();
    WATCHED.store(0, Ordering::SeqCst);
    (DIRTY.load(Ordering::SeqCst), FREED.load(Ordering::SeqCst))
}

/// A value with padding and a `Drop` that wipes nothing, the shape of a key
/// whose fields zeroize but whose padding doesn't.
#[repr(C)]
struct Padded {
    byte: u8,
    word: u64,
}

const MARKER: u8 = 0xAA;

/// A `Padded` whose padding bytes, like its fields, are all `MARKER`.
fn marked() -> Padded {
    // SAFETY: every bit pattern is a valid `Padded`.
    unsafe {
        std::mem::transmute::<[u8; size_of::<Padded>()], Padded>([MARKER; size_of::<Padded>()])
    }
}

#[test]
fn a_freed_block_is_all_zero_padding_included() {
    // The detector sees a plain box's marker bytes.
    let size = size_of::<Padded>();
    let plain = Box::new(marked());
    assert_eq!(freed_dirty(size, || drop(plain)), (true, 1));

    let wiped = WipedBox::new(marked());
    assert_eq!(wiped.byte, MARKER);
    assert_eq!(freed_dirty(size, || drop(wiped)), (false, 1));

    // Every key type the agent keeps, read from the fixture, leaves an
    // all-zero block.
    let databases = common::unlocked_fixture(&common::ssh_db());
    let open = databases.open("fixture").expect("unlocked");
    let found = keys::scan(&open).found;
    let mut names: Vec<_> = found
        .iter()
        .map(|key| key.attachment_name.clone())
        .collect();
    names.sort_unstable();
    assert_eq!(names, ["id_ecdsa", "id_ed25519", "id_rsa"]);
    for key in &found {
        let private =
            keys::read_private_key(&open, key.entry_uuid, key.fingerprint).expect("the key reads");
        let boxed = WipedBox::new(private);
        assert_eq!(
            freed_dirty(size_of::<PrivateKey>(), || drop(boxed)),
            (false, 1),
            "{}",
            key.attachment_name
        );
    }
}
