//! The Android front ends: each is one way the system asks kpa for a
//! secret, and none uses another (`docs/module-structure.md`). What they
//! share is in `requesters`, `unlock` and `kpa-core`.

pub mod fill;
