//! Which answers which question: a pure decision. [`approval_of`] reads what
//! a check would ask from a question, and [`route`] picks between the check
//! and a prompt program.

use super::super::Question;

/// What a check asks: the sheet's reason, and the title of its second button.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Approval {
    /// What the user is asked to allow, the verb phrase that follows the
    /// program's name on the sheet: `use key "github" to log in to git@github.com`.
    pub(super) reason: String,
    /// The second button, `Use another authenticator`, if the question has a
    /// line between `Allow` and `Deny`. `None`: the sheet has `Cancel` alone.
    pub(super) another: Option<String>,
}

/// The approval `question` is, if it is one a check can answer: it carries
/// an action, and, if `with_lines`, its lines are `Allow`, an optional one
/// for the second button, and `Deny`; if not, it has none (the program offers
/// its own).
pub(super) fn approval_of(question: &Question, with_lines: bool) -> Option<Approval> {
    let reason = question
        .action
        .as_deref()
        .filter(|action| !action.is_empty())?;
    let another = match (with_lines, question.choices.as_slice()) {
        (false, []) => None,
        (true, [_allow, _deny]) => None,
        (true, [_allow, another, _deny]) => Some(another.clone()),
        _ => return None,
    };
    Some(Approval {
        reason: reason.to_string(),
        another,
    })
}

/// Who answers a question.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Route {
    /// The device check.
    Check,
    /// The prompt program.
    Program,
    /// Neither can: the question is refused.
    Nobody,
}

/// The device check answers an approval it can be made for, and the prompt
/// program everything else; with no program the question is refused where no
/// check can be made.
pub(super) fn route(is_approval: bool, can_check: bool, has_program: bool) -> Route {
    match (is_approval && can_check, has_program) {
        (true, _) => Route::Check,
        (false, true) => Route::Program,
        (false, false) => Route::Nobody,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn approval(lines: &[&str]) -> Question {
        Question::new("Approve?")
            .with_action("use key \"github\"")
            .with_choices(lines.iter().copied())
    }

    /// An SSH approval has no lines of its own, a passkey's has two or three,
    /// and the middle one titles the sheet's second button.
    #[test]
    fn an_approval_is_read_from_its_action_and_its_lines() {
        let reason = "use key \"github\"".to_string();

        assert_eq!(
            approval_of(&approval(&[]), false),
            Some(Approval {
                reason: reason.clone(),
                another: None
            })
        );
        assert_eq!(
            approval_of(&approval(&["Allow", "Deny"]), true),
            Some(Approval {
                reason: reason.clone(),
                another: None
            })
        );
        assert_eq!(
            approval_of(
                &approval(&["Allow", "Use another authenticator", "Deny"]),
                true
            ),
            Some(Approval {
                reason,
                another: Some("Use another authenticator".to_string())
            })
        );
    }

    /// A question with no action, or with lines of another shape than the
    /// asker wants, is for the program.
    #[test]
    fn what_is_not_an_approval_in_the_askers_shape_is_not_one() {
        let no_action = Question::new("Pick").with_choices(["Allow", "Deny"]);
        assert_eq!(approval_of(&no_action, true), None);
        assert_eq!(
            approval_of(&Question::new("Unlock").with_action(""), false),
            None
        );

        assert_eq!(approval_of(&approval(&["Allow", "Deny"]), false), None);
        assert_eq!(approval_of(&approval(&[]), true), None);
        assert_eq!(approval_of(&approval(&["a"]), true), None);
        assert_eq!(approval_of(&approval(&["a", "b", "c", "d"]), true), None);
    }

    /// Every case of the decision.
    #[test]
    fn the_check_answers_an_approval_it_can_make_and_the_program_the_rest() {
        // (is an approval, can check, has a program)
        let table = [
            (true, true, true, Route::Check),
            (true, true, false, Route::Check),
            (true, false, true, Route::Program),
            (true, false, false, Route::Nobody),
            (false, true, true, Route::Program),
            (false, true, false, Route::Nobody),
            (false, false, true, Route::Program),
            (false, false, false, Route::Nobody),
        ];
        for (is_approval, can_check, has_program, expected) in table {
            assert_eq!(
                route(is_approval, can_check, has_program),
                expected,
                "approval {is_approval}, can check {can_check}, program {has_program}"
            );
        }
    }
}
