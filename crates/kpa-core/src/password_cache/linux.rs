//! Linux: there is no quick unlock, and `quick_unlock_ttl` is refused.

use super::Enclave;

pub(super) const SUPPORTED: bool = false;

pub(super) fn system() -> Option<Box<dyn Enclave>> {
    None
}
