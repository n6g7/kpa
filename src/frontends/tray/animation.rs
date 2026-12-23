//! The macOS menu bar padlock's animation, as data: which frames take the
//! icon from what is on screen to a new [`LockShape`]. A pure function, so
//! the item (`macos/item.rs`) only draws and times what it returns.
//!
//! The shackle rises when kpa unlocks and drops when it locks, over
//! [`FRAMES`] images and then the static icon. The images are drawn by
//! `assets/icon/generate.py`, which says how the shackle moves; [`UNLOCK_P`]
//! is how far up it is in each unlock image, copied from there, which is what
//! lets a reversal continue from the pose on screen.
//!
//! Built on every OS only so its tests run in Linux CI.
#![cfg_attr(not(target_os = "macos"), allow(dead_code))]

use std::time::Duration;

use super::LockShape;

/// The images between the static locked and unlocked icons, in each direction.
pub(super) const FRAMES: usize = 9;

/// How long each image stays on screen.
pub(super) const FRAME_TIME: Duration = Duration::from_millis(30);

/// How far up the shackle is in unlock image `i`: 0 is closed, 1 is the
/// unlocked icon's, and the spring overshoots past 1. Lock image `i` has
/// `1 - UNLOCK_P[i]`.
const UNLOCK_P: [f32; FRAMES] = [
    0.3215, 0.8839, 1.2469, 1.2947, 1.149, 0.986, 0.9084, 0.9207, 0.9731,
];

/// An image of the icon, and so what is on screen.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum Pose {
    /// A static icon.
    Still(LockShape),
    /// Unlock image `i`, `0..FRAMES`.
    Unlocking(usize),
    /// Lock image `i`, `0..FRAMES`.
    Locking(usize),
}

impl Pose {
    /// How far up the shackle is, for the poses in between.
    fn raised(self) -> Option<f32> {
        match self {
            Pose::Still(_) => None,
            Pose::Unlocking(i) => Some(UNLOCK_P[i]),
            Pose::Locking(i) => Some(1.0 - UNLOCK_P[i]),
        }
    }
}

/// The poses to show, one per [`FRAME_TIME`], to get from `shown` to `target`;
/// the last is `target`'s static icon. Empty when `shown` already is it.
///
/// An error shows at once, as does everything with `reduce_motion`. A
/// direction that was already playing carries on. The opposite one starts at
/// the first image whose shackle is no further along than the one on screen,
/// so the icon turns round where it is instead of starting over.
pub(super) fn plan(shown: Pose, target: LockShape, reduce_motion: bool) -> Vec<Pose> {
    let end = Pose::Still(target);
    if shown == end {
        return Vec::new();
    }
    let from = match (target, shown) {
        _ if reduce_motion => FRAMES,
        (LockShape::Error, _) | (LockShape::Locked, Pose::Still(LockShape::Error)) => FRAMES,
        (LockShape::Unlocked, Pose::Unlocking(i)) | (LockShape::Locked, Pose::Locking(i)) => i + 1,
        (LockShape::Unlocked, Pose::Locking(_)) => {
            let at = shown.raised().unwrap_or(0.0);
            first(|i| UNLOCK_P[i] >= at)
        }
        (LockShape::Locked, Pose::Unlocking(_)) => {
            let at = shown.raised().unwrap_or(1.0);
            first(|i| 1.0 - UNLOCK_P[i] <= at)
        }
        _ => 0,
    };
    let frame = |i| match target {
        LockShape::Unlocked => Pose::Unlocking(i),
        _ => Pose::Locking(i),
    };
    (from..FRAMES)
        .map(frame)
        .chain(std::iter::once(end))
        .collect()
}

/// The poses to show when nothing is on screen yet: `target`'s static icon,
/// at once, so the item always has an image.
pub(super) fn at_start(target: LockShape) -> Vec<Pose> {
    vec![Pose::Still(target)]
}

/// The first image for which `at` holds, or [`FRAMES`] for none.
fn first(at: impl Fn(usize) -> bool) -> usize {
    (0..FRAMES).find(|&i| at(i)).unwrap_or(FRAMES)
}

#[cfg(test)]
mod tests {
    use super::*;
    use LockShape::{Error, Locked, Unlocked};

    fn still(shape: LockShape) -> Pose {
        Pose::Still(shape)
    }

    fn all(frame: fn(usize) -> Pose, to: LockShape) -> Vec<Pose> {
        (0..FRAMES).map(frame).chain([still(to)]).collect()
    }

    #[test]
    fn the_first_draw_is_the_static_icon_whatever_the_shape() {
        for shape in [Locked, Unlocked, Error] {
            assert_eq!(at_start(shape), vec![still(shape)]);
        }
    }

    #[test]
    fn an_unlock_plays_every_image_then_the_static_icon() {
        assert_eq!(
            plan(still(Locked), Unlocked, false),
            all(Pose::Unlocking, Unlocked)
        );
    }

    #[test]
    fn a_lock_plays_every_image_then_the_static_icon() {
        assert_eq!(
            plan(still(Unlocked), Locked, false),
            all(Pose::Locking, Locked)
        );
    }

    #[test]
    fn nothing_plays_when_the_icon_already_is_the_target() {
        for shape in [Locked, Unlocked, Error] {
            assert_eq!(plan(still(shape), shape, false), vec![]);
        }
    }

    #[test]
    fn an_error_shows_at_once_from_anywhere() {
        for shown in [
            still(Locked),
            still(Unlocked),
            Pose::Unlocking(3),
            Pose::Locking(3),
        ] {
            assert_eq!(plan(shown, Error, false), vec![still(Error)]);
        }
    }

    #[test]
    fn leaving_the_error_for_locked_is_at_once() {
        assert_eq!(plan(still(Error), Locked, false), vec![still(Locked)]);
    }

    #[test]
    fn leaving_the_error_for_unlocked_plays_the_unlock() {
        assert_eq!(
            plan(still(Error), Unlocked, false),
            all(Pose::Unlocking, Unlocked)
        );
    }

    #[test]
    fn reduce_motion_jumps_to_the_end_icon() {
        for shown in [still(Locked), still(Unlocked), Pose::Unlocking(2)] {
            for target in [Locked, Unlocked, Error] {
                let plan = plan(shown, target, true);
                if shown == still(target) {
                    assert_eq!(plan, vec![]);
                } else {
                    assert_eq!(plan, vec![still(target)]);
                }
            }
        }
    }

    #[test]
    fn the_same_direction_carries_on_from_the_image_shown() {
        let plan = plan(Pose::Unlocking(4), Unlocked, false);
        assert_eq!(plan.first(), Some(&Pose::Unlocking(5)));
        assert_eq!(plan.last(), Some(&still(Unlocked)));
        assert_eq!(plan.len(), FRAMES - 5 + 1);
        let plan = super::plan(Pose::Locking(8), Locked, false);
        assert_eq!(plan, vec![still(Locked)]);
    }

    #[test]
    fn a_lock_during_an_unlock_continues_from_the_pose_on_screen() {
        for i in 0..FRAMES {
            let shown = Pose::Unlocking(i);
            let plan = plan(shown, Locked, false);
            assert_eq!(plan.last(), Some(&still(Locked)));
            let Some(Pose::Locking(j)) = plan.first().copied() else {
                // No lock image is that far down: straight to the end.
                assert_eq!(plan, vec![still(Locked)]);
                continue;
            };
            let at = shown.raised().unwrap();
            assert!(Pose::Locking(j).raised().unwrap() <= at, "{shown:?}");
            if j > 0 {
                assert!(Pose::Locking(j - 1).raised().unwrap() > at, "{shown:?}");
            }
        }
    }

    #[test]
    fn an_unlock_during_a_lock_continues_from_the_pose_on_screen() {
        for j in 0..FRAMES {
            let shown = Pose::Locking(j);
            let plan = plan(shown, Unlocked, false);
            assert_eq!(plan.last(), Some(&still(Unlocked)));
            let Some(Pose::Unlocking(i)) = plan.first().copied() else {
                assert_eq!(plan, vec![still(Unlocked)]);
                continue;
            };
            let at = shown.raised().unwrap();
            assert!(Pose::Unlocking(i).raised().unwrap() >= at, "{shown:?}");
            if i > 0 {
                assert!(Pose::Unlocking(i - 1).raised().unwrap() < at, "{shown:?}");
            }
        }
    }

    #[test]
    fn a_quick_lock_right_after_an_unlock_starts_with_the_shackle_still_up() {
        // The first unlock image is a third of the way up: the lock starts
        // from the image closest to that, not from fully raised.
        assert_eq!(
            plan(Pose::Unlocking(0), Locked, false).first(),
            Some(&Pose::Locking(1))
        );
    }
}
