//! [`Setup`]: which program asks each kind of question, as the config says,
//! and the [`Screens`] it makes. Where the lookup is made is one place, so
//! what asks what is in no other.

use std::sync::Arc;

use super::{ChoiceProgram, ConfirmProgram, Screen, SecretProgram};

/// The prompt program for each kind of question, as an argv.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Setup {
    /// Asks for the master password.
    pub secret: Vec<String>,
    /// Asks whether to allow an SSH signature.
    pub ssh_approvals: Vec<String>,
    /// Asks whether to allow a passkey sign-in, and which account to sign in
    /// with.
    pub passkeys: Vec<String>,
}

/// How each kind of question is shown.
pub struct Screens {
    pub secret: Arc<dyn Screen>,
    pub ssh_approvals: Arc<dyn Screen>,
    pub passkeys: Arc<dyn Screen>,
}

impl Setup {
    /// The screens that show each kind of question with its program.
    pub fn screens(self) -> Screens {
        Screens {
            secret: Arc::new(SecretProgram::new(self.secret)),
            ssh_approvals: Arc::new(ConfirmProgram::new(self.ssh_approvals)),
            passkeys: Arc::new(ChoiceProgram::new(self.passkeys)),
        }
    }
}
