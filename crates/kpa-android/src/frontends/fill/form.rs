//! The form as Kotlin flattens it: plain data, with nothing of the system's
//! view structure in it.

use crate::requesters::{self, Target};

/// One fillable field.
#[derive(Debug, Clone, Default, PartialEq, Eq, uniffi::Record)]
pub struct FormField {
    /// What Kotlin calls the field: the position of its `AutofillId` in the
    /// list Kotlin keeps. Rust hands it back for the fields it picks.
    pub autofill_id: u32,
    /// The autofill hints the app or the page gives: `username`,
    /// `password`, `emailAddress`, `smsOTPCode`, or a page's `autocomplete`
    /// tokens.
    pub hints: Vec<String>,
    /// Android's `InputType` flags.
    pub input_type: i32,
    /// The HTML attributes of the field's `<input>`, for a web page.
    pub attributes: Vec<HtmlAttribute>,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct HtmlAttribute {
    pub name: String,
    pub value: String,
}

/// A form to fill, with who it is for.
#[derive(Debug, Clone, Default, PartialEq, Eq, uniffi::Record)]
pub struct FlatForm {
    /// The package of the app whose form it is, as the system reports it.
    pub package_name: String,
    /// The page's scheme, when the form is a web page's.
    pub web_scheme: Option<String>,
    /// The page's domain, with no port.
    pub web_domain: Option<String>,
    pub fields: Vec<FormField>,
}

/// Which of a form's fields kpa fills.
#[derive(Debug, Clone, Default, PartialEq, Eq, uniffi::Record)]
pub struct DetectedFields {
    pub username: Option<u32>,
    pub password: Option<u32>,
    pub one_time_code: Option<u32>,
}

impl FlatForm {
    /// What the form is for, given the SHA-256 digests of the signing
    /// certificates of the app it belongs to (`requesters::target`).
    pub fn target(&self, certificates: &[Vec<u8>]) -> Option<Target> {
        let web = match (&self.web_scheme, &self.web_domain) {
            (Some(scheme), Some(domain)) => Some((scheme.as_str(), domain.as_str())),
            _ => None,
        };
        requesters::target(&self.package_name, certificates, web)
    }
}
