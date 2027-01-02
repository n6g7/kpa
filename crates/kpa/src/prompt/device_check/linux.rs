//! Linux: there is no device check, and the prompt programs answer every
//! confirmation.

use super::Checker;

pub(super) const SUPPORTED: bool = false;

pub(super) fn system() -> Option<Box<dyn Checker>> {
    None
}
