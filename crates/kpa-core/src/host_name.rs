//! What a host name is, in the one form two of them are compared in. A page's
//! host, an entry URL's host and a passkey's site id each reach kpa as text,
//! and each is a host name only if it is this: so what compares them can compare
//! bytes.
//!
//! Knows nothing of URLs or entries: text in, a yes or no out. A caller that
//! has text in another form puts it in this one first (a URL's host is
//! lower-cased and loses a trailing dot), and one that must take the text as it
//! is (a stored site id) asks without that, so a name that isn't in this form
//! is no host name to it.

/// The most bytes a name may have as a host (RFC 1035): a longer one is no
/// host, and a prompt can show any host whole.
const MAX_LEN: usize = 253;

/// Whether `name` is a host name in canonical form: lower-case letters,
/// digits, `-` and `_` between non-empty labels, so with no dot at either end,
/// and at most 253 bytes long. A pattern such as `*.example.com`, a name with a
/// port or a path, and an IDN host that isn't in its ASCII form are none.
pub fn is_canonical(name: &str) -> bool {
    let label_ok = |label: &str| {
        !label.is_empty()
            && label.bytes().all(|byte| {
                byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'-' | b'_')
            })
    };
    name.len() <= MAX_LEN && name.split('.').all(label_ok)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_of_lower_case_labels_are_canonical() {
        let name_of_253_bytes = format!("{0}.{0}.{0}.{1}", "a".repeat(63), "a".repeat(61));
        assert_eq!(name_of_253_bytes.len(), 253);

        for name in [
            "example.com",
            "localhost",
            "xn--bcher-kva.example",
            "my_host.example.com",
            "a-b.example",
            "4chan.org",
            "192.168.1.1",
            "a",
            &name_of_253_bytes,
        ] {
            assert!(is_canonical(name), "{name}");
        }
    }

    #[test]
    fn anything_else_is_not() {
        let name_of_254_bytes = format!("{0}.{0}.{0}.{1}", "a".repeat(63), "a".repeat(62));
        assert_eq!(name_of_254_bytes.len(), 254);

        for name in [
            "",
            "Example.com",
            "example.COM",
            "example.com.",
            ".example.com",
            "exa..mple.com",
            "exa mple.com",
            "*.example.com",
            "https://example.com",
            "example.com/login",
            "example.com:8443",
            "b\u{fc}cher.example",
            "[::1]",
            "::1",
            &name_of_254_bytes,
        ] {
            assert!(!is_canonical(name), "{name}");
        }
    }
}
