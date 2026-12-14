//! Linux: `fuzzel`'s dmenu mode, with the answer hidden.

pub(super) fn argv() -> Vec<String> {
    vec![
        "sh".to_string(),
        "-c".to_string(),
        "exec fuzzel --dmenu --password --prompt \"$KPA_PROMPT_MESSAGE\"".to_string(),
    ]
}
