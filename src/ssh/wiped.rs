//! A heap allocation that is wiped whole before it is freed.

use std::mem::ManuallyDrop;
use std::ops::{Deref, DerefMut};

/// A `T` on the heap whose whole block, padding included, is zeroed after
/// `T` drops and before the block is freed.
///
/// A key type such as `ssh_key::PrivateKey` zeroizes its secret fields when
/// it drops, but not the padding between them, and `Box::new` copies the
/// whole value from the stack, padding too. A key decoded in a stack slot
/// that an earlier decode left a seed in carries that seed into the box's
/// padding, and a plain `Box` frees it unwiped (`docs/threat-model.md` G-6).
/// Wiping the block from outside the type clears fields and padding alike.
///
/// The wipe covers this block only. Whatever `T` points to is `T`'s to wipe,
/// and the stack value `new` copied from is the thread's (NG-4).
pub struct WipedBox<T>(Box<ManuallyDrop<T>>);

impl<T> WipedBox<T> {
    pub fn new(value: T) -> WipedBox<T> {
        WipedBox(Box::new(ManuallyDrop::new(value)))
    }
}

impl<T> Deref for WipedBox<T> {
    type Target = T;

    fn deref(&self) -> &T {
        &self.0
    }
}

impl<T> DerefMut for WipedBox<T> {
    fn deref_mut(&mut self) -> &mut T {
        &mut self.0
    }
}

impl<T> Drop for WipedBox<T> {
    fn drop(&mut self) {
        let block: *mut ManuallyDrop<T> = &mut *self.0;
        // SAFETY: the value is live and dropped here once: the `ManuallyDrop`
        // keeps the box from dropping it again, and `self` is not used after.
        // `zeroize_flat_type` then writes `size_of::<T>()` bytes through the
        // block's own pointer, which the box owns and has not freed yet.
        // Writing zero bytes over a dropped `T` is sound: nothing reads it as
        // a `T` again, and the write initializes the padding.
        unsafe {
            ManuallyDrop::drop(&mut *block);
            zeroize::zeroize_flat_type(block);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn it_reads_and_writes_like_a_box() {
        let mut boxed = WipedBox::new(vec![1, 2]);
        boxed.push(3);
        assert_eq!(*boxed, [1, 2, 3]);
    }
}
