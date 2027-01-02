//! Linux: no built-in program. No program that asks for a password is on every
//! desktop (`zenity` is GNOME's, `kdialog` KDE's, a dmenu-style launcher the
//! user's own), so `password_prompt` is required and the config load says so
//! when it is missing.

pub(super) fn argv() -> Option<Vec<String>> {
    None
}

#[cfg(test)]
mod tests {
    /// There is no built-in program, so the config has to name one.
    #[test]
    fn there_is_no_built_in_password_prompt() {
        assert_eq!(super::argv(), None);
    }
}
