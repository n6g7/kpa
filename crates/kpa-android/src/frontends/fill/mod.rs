//! The fill service's decisions (`docs/android.md` § 6.2): what a form is
//! made of, which of its fields hold the username, the password and a
//! one-time code, and what a request is for. Pure: data in, a decision out.
//! Kotlin flattens the form the system hands it and acts on the answer.

mod detect;
mod form;
mod service;
mod shown;

pub use form::{DetectedFields, FlatForm, FormField, HtmlAttribute};
pub use service::{Fill, FillError, FilledField, Offer, Suggestion};

/// Which of the form's fields hold the username, the password and a
/// one-time code, or `None` for a form with none of them, which the system
/// is shown nothing for.
#[uniffi::export]
pub fn detect_fields(form: FlatForm) -> Option<DetectedFields> {
    detect::detect(&form.fields)
}
