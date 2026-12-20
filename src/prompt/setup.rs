//! [`Setup`]: which program asks each kind of question, and how long a prompt
//! may stay up, as the config says; the [`Programs`] it makes, and the
//! [`Askers`] they are given to. Where the lookup is made is one place, so
//! what asks what is in no other.

use std::sync::Arc;
use std::time::Duration;

use super::{
    Approval, ApprovalAsker, ApprovalProgram, Choice, ChoiceProgram, MenuAsker, Program,
    PromptQueue, Question, SecretAsker, SecretProgram,
};

/// The prompt program for each kind of question, as an argv, and the settings
/// the askers are built with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Setup {
    /// Asks for the master password.
    pub secret: Vec<String>,
    /// Asks whether to allow an SSH signature.
    pub ssh_approval: Vec<String>,
    /// Asks whether to allow a passkey sign-in, and which account to sign in
    /// with.
    pub passkeys: Vec<String>,
    pub settings: Settings,
}

/// What an asker is built with besides its program.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settings {
    /// How long the password prompt may stay up.
    pub secret_timeout: Duration,
    /// How long an SSH approval may stay up.
    pub ssh_approval_timeout: Duration,
    /// How long a passkey approval or menu may stay up.
    pub passkeys_timeout: Duration,
}

/// How each kind of question is put to the user: the programs, which tests
/// replace with their own.
pub struct Programs {
    pub secret: Arc<dyn Program<Question>>,
    pub ssh_approval: Arc<dyn Program<Approval>>,
    pub passkey_approval: Arc<dyn Program<Approval>>,
    pub passkey_choice: Arc<dyn Program<Choice>>,
}

/// The askers the front ends are handed.
pub struct Askers {
    /// Asks for a password: `unlock`, and every unlock another front end
    /// raises.
    pub secret: Arc<SecretAsker>,
    /// Asks the SSH agent's approvals.
    pub ssh_approval: ApprovalAsker,
    /// Asks the passkeys' approvals and menus.
    pub passkeys: Arc<MenuAsker>,
}

impl Setup {
    /// The programs the config names.
    pub fn programs(&self) -> Programs {
        let passkeys = Arc::new(ChoiceProgram::new(self.passkeys.clone()));
        Programs {
            secret: Arc::new(SecretProgram::new(self.secret.clone())),
            ssh_approval: Arc::new(ApprovalProgram::new(self.ssh_approval.clone())),
            passkey_approval: passkeys.clone(),
            passkey_choice: passkeys,
        }
    }
}

impl Programs {
    /// The askers that ask through these programs, in `queue`, so that only
    /// one prompt is on screen at a time.
    pub fn askers(self, queue: &Arc<PromptQueue>, settings: &Settings) -> Askers {
        Askers {
            secret: Arc::new(SecretAsker::new(
                Arc::clone(queue),
                self.secret,
                settings.secret_timeout,
            )),
            ssh_approval: ApprovalAsker::new(
                Arc::clone(queue),
                self.ssh_approval,
                settings.ssh_approval_timeout,
            ),
            passkeys: Arc::new(MenuAsker::new(
                Arc::clone(queue),
                self.passkey_approval,
                self.passkey_choice,
                settings.passkeys_timeout,
            )),
        }
    }
}

#[cfg(test)]
impl Programs {
    /// Programs of tests: `secret` answers secrets, and every approval and
    /// choice is answered by a script nobody wrote a step for.
    pub(crate) fn scripted(secret: super::Scripted<zeroize::Zeroizing<String>>) -> Programs {
        Programs {
            secret: Arc::new(secret),
            ssh_approval: Arc::new(super::Scripted::<super::Decision>::new()),
            passkey_approval: Arc::new(super::Scripted::<usize>::new()),
            passkey_choice: Arc::new(super::Scripted::<usize>::new()),
        }
    }
}
