//! Who answers a confirmation: a pure decision.

/// Who answers a confirmation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Route {
    /// The device check.
    Check,
    /// The prompt program.
    Program,
    /// Neither can: there is no way to ask.
    Nobody,
}

/// The device check answers a confirmation it can be made for, and the prompt
/// program the rest; with no program there is no way to ask where no check
/// can be made.
pub(super) fn route(can_check: bool, has_program: bool) -> Route {
    match (can_check, has_program) {
        (true, _) => Route::Check,
        (false, true) => Route::Program,
        (false, false) => Route::Nobody,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every case of the decision.
    #[test]
    fn the_check_answers_where_it_can_be_made_and_the_program_otherwise() {
        // (can check, has a program)
        let table = [
            (true, true, Route::Check),
            (true, false, Route::Check),
            (false, true, Route::Program),
            (false, false, Route::Nobody),
        ];
        for (can_check, has_program, expected) in table {
            assert_eq!(
                route(can_check, has_program),
                expected,
                "can check {can_check}, program {has_program}"
            );
        }
    }
}
