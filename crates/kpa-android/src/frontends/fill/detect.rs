//! Which fields of a form hold the username, the password and a one-time
//! code (`docs/android.md` § 6.2). Each field is read by its hints first,
//! then by its input type, then by its HTML attributes, and the first of
//! these that says anything decides it. Per kind, the field decided by the
//! strongest of those, and the first in form order among equals, is the one
//! picked. Pure, and it reads no more of a form than the limits below.

use super::form::{DetectedFields, FormField};

/// The fields of a form that are read; the rest are ignored.
const MAX_FIELDS: usize = 512;
/// The hints of a field that are read.
const MAX_HINTS: usize = 16;
/// The HTML attributes of a field that are read.
const MAX_ATTRIBUTES: usize = 64;
/// The characters of a hint or an attribute that are read.
const MAX_TEXT: usize = 128;

/// What a field is for, as far as a login goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Role {
    Username,
    Password,
    OneTimeCode,
    /// Not filled from a login: a new or repeated password, a field the page
    /// hides, a checkbox, a button.
    Other,
}

/// What decided a field's role, the strongest first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Evidence {
    Hints,
    InputType,
    Attributes,
}

/// Android's `InputType` flags (`android.text.InputType`).
mod input_type {
    pub const MASK_CLASS: u32 = 0xf;
    pub const MASK_VARIATION: u32 = 0xff0;
    pub const CLASS_TEXT: u32 = 0x1;
    pub const TEXT_EMAIL_ADDRESS: u32 = 0x20;
    pub const TEXT_PASSWORD: u32 = 0x80;
    pub const TEXT_VISIBLE_PASSWORD: u32 = 0x90;
    pub const TEXT_WEB_EMAIL_ADDRESS: u32 = 0xd0;
    pub const TEXT_WEB_PASSWORD: u32 = 0xe0;
}

/// The fields of the form that hold a username, a password and a one-time
/// code, or `None` if none of them does.
pub fn detect(fields: &[FormField]) -> Option<DetectedFields> {
    let mut best: [Option<(Evidence, u32)>; 3] = [None; 3];
    for field in fields.iter().take(MAX_FIELDS) {
        let Some((role, evidence)) = classify(field) else {
            continue;
        };
        let slot = match role {
            Role::Username => 0,
            Role::Password => 1,
            Role::OneTimeCode => 2,
            Role::Other => continue,
        };
        // A later field of the same evidence doesn't replace an earlier one.
        if best[slot].is_none_or(|(held, _)| evidence < held) {
            best[slot] = Some((evidence, field.autofill_id));
        }
    }
    let [username, password, one_time_code] = best.map(|slot| slot.map(|(_, id)| id));
    (username.is_some() || password.is_some() || one_time_code.is_some()).then_some(
        DetectedFields {
            username,
            password,
            one_time_code,
        },
    )
}

fn classify(field: &FormField) -> Option<(Role, Evidence)> {
    // A field the page hides is no field to fill, whatever else it says.
    if attribute(field, "visibility").is_some_and(|v| v.eq_ignore_ascii_case("invisible")) {
        return Some((Role::Other, Evidence::Attributes));
    }
    by_hints(field)
        .map(|role| (role, Evidence::Hints))
        .or_else(|| by_input_type(field).map(|role| (role, Evidence::InputType)))
        .or_else(|| by_attributes(field).map(|role| (role, Evidence::Attributes)))
}

/// What one autofill hint or `autocomplete` token says, in Android's names
/// and the web's.
fn role_of_token(token: &str) -> Option<Role> {
    match token.to_ascii_lowercase().as_str() {
        "username" | "email" | "emailaddress" => Some(Role::Username),
        "password" | "current-password" => Some(Role::Password),
        "smsotpcode" | "one-time-code" => Some(Role::OneTimeCode),
        "newpassword" | "new-password" | "newusername" | "new-username" => Some(Role::Other),
        _ => None,
    }
}

fn clip(text: &str) -> &str {
    match text.char_indices().nth(MAX_TEXT) {
        Some((end, _)) => &text[..end],
        None => text,
    }
}

fn by_hints(field: &FormField) -> Option<Role> {
    field
        .hints
        .iter()
        .take(MAX_HINTS)
        .find_map(|hint| role_of_token(clip(hint).trim()))
}

fn by_input_type(field: &FormField) -> Option<Role> {
    use input_type::*;
    let flags = field.input_type as u32;
    if flags & MASK_CLASS != CLASS_TEXT {
        // A numeric password is a PIN or a code: the attributes may say which.
        return None;
    }
    match flags & MASK_VARIATION {
        TEXT_PASSWORD | TEXT_VISIBLE_PASSWORD | TEXT_WEB_PASSWORD => Some(Role::Password),
        TEXT_EMAIL_ADDRESS | TEXT_WEB_EMAIL_ADDRESS => Some(Role::Username),
        _ => None,
    }
}

/// The value of the HTML attribute `name`, the first if it is given twice.
fn attribute<'a>(field: &'a FormField, name: &str) -> Option<&'a str> {
    field
        .attributes
        .iter()
        .take(MAX_ATTRIBUTES)
        .find(|attribute| attribute.name.eq_ignore_ascii_case(name))
        .map(|attribute| clip(&attribute.value))
}

/// The types of `<input>` that hold text a login could go in. Any other
/// type is no field to fill.
const TEXT_TYPES: [&str; 6] = ["text", "email", "tel", "number", "url", "password"];

fn by_attributes(field: &FormField) -> Option<Role> {
    let autocomplete = attribute(field, "autocomplete").unwrap_or_default();
    if let Some(role) = autocomplete.split_whitespace().find_map(role_of_token) {
        return Some(role);
    }
    let kind = attribute(field, "type")
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    if !kind.is_empty() && !TEXT_TYPES.contains(&kind.as_str()) {
        return Some(Role::Other);
    }
    let words = ["name", "id", "label", "placeholder", "aria-label"]
        .into_iter()
        .filter_map(|name| attribute(field, name))
        .collect::<Vec<_>>()
        .join(" ")
        .to_lowercase();
    let role = role_of_words(&words);
    match (kind.as_str(), role) {
        // A password field is one, whatever its name says.
        ("password", Some(Role::Other)) => Some(Role::Other),
        ("password", _) => Some(Role::Password),
        ("email", Some(Role::Other)) => Some(Role::Other),
        ("email", _) => Some(Role::Username),
        _ => role,
    }
}

/// What the words a page names a field by say: its `name`, `id`, label,
/// placeholder. `words` is lowercase.
fn role_of_words(words: &str) -> Option<Role> {
    let tokens: Vec<&str> = words
        .split(|c: char| !c.is_alphanumeric())
        .filter(|token| !token.is_empty())
        .collect();
    let joined: String = tokens.concat();
    let has = |needles: &[&str]| needles.iter().any(|needle| joined.contains(needle));
    let short_token = |shorts: &[&str]| {
        tokens.iter().any(|token| {
            shorts
                .iter()
                .any(|short| token.starts_with(short) || token.ends_with(short))
        })
    };

    if short_token(&["otp", "totp", "2fa", "mfa"])
        || has(&[
            "onetime",
            "verificationcode",
            "verifycode",
            "authcode",
            "authenticatorcode",
            "securitycode",
            "twofactor",
            "twostep",
            "smscode",
        ])
    {
        return Some(Role::OneTimeCode);
    }
    if has(&["password", "passwd", "pwd"]) {
        let is_new = has(&[
            "newpass",
            "newpwd",
            "createpass",
            "choosepass",
            "confirm",
            "repeat",
            "retype",
            "reenter",
            "passwordagain",
        ]) || tokens.contains(&"new");
        return Some(if is_new { Role::Other } else { Role::Password });
    }
    has(&[
        "username",
        "userid",
        "userlogin",
        "login",
        "email",
        "identifier",
        "accountname",
    ])
    .then_some(Role::Username)
}

#[cfg(test)]
mod tests {
    use super::super::form::HtmlAttribute;
    use super::*;

    /// `InputType.TYPE_CLASS_TEXT | TYPE_TEXT_VARIATION_PASSWORD`
    /// (`textPassword` in a layout), from the constants of
    /// <https://developer.android.com/reference/android/text/InputType>.
    const TEXT_PASSWORD: i32 = 0x81;
    /// `textEmailAddress`.
    const TEXT_EMAIL: i32 = 0x21;
    /// `textWebPassword`, what a WebView's password field reports.
    const TEXT_WEB_PASSWORD: i32 = 0xe1;
    /// `numberPassword`: `TYPE_CLASS_NUMBER | TYPE_NUMBER_VARIATION_PASSWORD`.
    const NUMBER_PASSWORD: i32 = 0x12;
    /// `text`.
    const TEXT: i32 = 0x1;

    fn field(autofill_id: u32) -> FormField {
        FormField {
            autofill_id,
            ..FormField::default()
        }
    }

    fn hinted(autofill_id: u32, hints: &[&str]) -> FormField {
        FormField {
            hints: hints.iter().map(|h| h.to_string()).collect(),
            ..field(autofill_id)
        }
    }

    fn typed(autofill_id: u32, input_type: i32) -> FormField {
        FormField {
            input_type,
            ..field(autofill_id)
        }
    }

    fn attributed(autofill_id: u32, attributes: &[(&str, &str)]) -> FormField {
        FormField {
            attributes: attributes
                .iter()
                .map(|(name, value)| HtmlAttribute {
                    name: name.to_string(),
                    value: value.to_string(),
                })
                .collect(),
            ..field(autofill_id)
        }
    }

    /// A field as Chrome hands it to a fill service: a virtual view whose
    /// `autocomplete` is split into autofill hints, and whose `<input>` has
    /// the attributes `FormData.fillViewStructure` writes
    /// (`components/android_autofill/browser/java/src/org/chromium/components/autofill/FormData.java`
    /// in Chromium). Its input type is unset.
    fn chrome_field(
        autofill_id: u32,
        autocomplete: &str,
        name: &str,
        kind: &str,
        id: &str,
    ) -> FormField {
        let mut field = attributed(
            autofill_id,
            &[
                ("name", name),
                ("type", kind),
                ("label", ""),
                ("ua-autofill-hints", ""),
                ("id", id),
                ("crowdsourcing-autofill-hints", ""),
                ("computed-autofill-hints", ""),
                ("visibility", "visible"),
                ("maxlength", "524288"),
            ],
        );
        field.hints = autocomplete
            .split(' ')
            .filter(|t| !t.is_empty())
            .map(str::to_owned)
            .collect();
        field
    }

    fn found(fields: &[FormField]) -> Option<(Option<u32>, Option<u32>, Option<u32>)> {
        detect(fields).map(|d| (d.username, d.password, d.one_time_code))
    }

    // Apps.

    /// An activity with `android:autofillHints="username"` and
    /// `"password"` on its two `EditText`s, the way
    /// <https://developer.android.com/identity/autofill/autofill-optimize>
    /// says to mark a login.
    #[test]
    fn an_app_with_autofill_hints() {
        let form = [
            FormField {
                input_type: TEXT,
                ..hinted(1, &["username"])
            },
            FormField {
                input_type: TEXT_PASSWORD,
                ..hinted(2, &["password"])
            },
        ];
        assert_eq!(found(&form), Some((Some(1), Some(2), None)));
    }

    /// Compose's `ContentType.EmailAddress` and `ContentType.Password`
    /// (`Modifier.semantics { contentType = … }`,
    /// <https://developer.android.com/develop/ui/compose/autofill>) give
    /// the framework the hints `emailAddress` and `password`.
    #[test]
    fn a_compose_app_with_content_types() {
        let form = [hinted(10, &["emailAddress"]), hinted(11, &["password"])];
        assert_eq!(found(&form), Some((Some(10), Some(11), None)));
    }

    /// An app that sets no hints but has `android:inputType="textEmailAddress"`
    /// and `"textPassword"` on its fields, as layouts have since API 1.
    #[test]
    fn an_app_with_only_input_types() {
        let form = [typed(1, TEXT_EMAIL), typed(2, TEXT_PASSWORD)];
        assert_eq!(found(&form), Some((Some(1), Some(2), None)));
    }

    /// A plain text field above a password, with no hint and no type that
    /// says it is a username, isn't guessed at: a search box looks the
    /// same.
    #[test]
    fn a_plain_text_field_is_not_a_username() {
        let form = [typed(1, TEXT), typed(2, TEXT_PASSWORD)];
        assert_eq!(found(&form), Some((None, Some(2), None)));
    }

    #[test]
    fn a_sign_in_with_a_sms_code() {
        let form = [hinted(1, &["smsOTPCode"])];
        assert_eq!(found(&form), Some((None, None, Some(1))));
    }

    #[test]
    fn a_numeric_password_is_decided_by_the_attributes() {
        let pin = FormField {
            input_type: NUMBER_PASSWORD,
            ..attributed(1, &[("name", "otp")])
        };
        assert_eq!(found(&[pin]), Some((None, None, Some(1))));
        // With nothing to say, it is neither a password nor a code.
        assert_eq!(found(&[typed(1, NUMBER_PASSWORD)]), None);
    }

    // Chrome.

    /// `<input type=email autocomplete=username>` and
    /// `<input type=password autocomplete=current-password>`, the markup
    /// <https://developers.google.com/web/fundamentals/design-and-ux/input/forms>
    /// recommends for a sign-in form, as Chrome hands them on.
    #[test]
    fn chrome_with_autocomplete() {
        let form = [
            chrome_field(1, "username", "email", "email", "email"),
            chrome_field(2, "current-password", "pass", "password", "pass"),
        ];
        assert_eq!(found(&form), Some((Some(1), Some(2), None)));
    }

    /// The same form as a site with no `autocomplete` writes it: Chrome
    /// gives no hint, and the field's own attributes say what it is.
    #[test]
    fn chrome_without_autocomplete() {
        let form = [
            chrome_field(1, "", "login", "text", "login_field"),
            chrome_field(2, "", "password", "password", "password"),
            chrome_field(3, "", "commit", "submit", ""),
        ];
        assert_eq!(found(&form), Some((Some(1), Some(2), None)));
    }

    /// Chrome's fields of a form with several `autocomplete` tokens
    /// (`section-login username webauthn`).
    #[test]
    fn chrome_with_a_section_and_webauthn_token() {
        let form = [
            chrome_field(1, "section-login username webauthn", "u", "text", ""),
            chrome_field(2, "current-password", "p", "password", ""),
        ];
        assert_eq!(found(&form), Some((Some(1), Some(2), None)));
    }

    #[test]
    fn chrome_with_a_one_time_code_field() {
        let form = [chrome_field(7, "one-time-code", "code", "text", "otp")];
        assert_eq!(found(&form), Some((None, None, Some(7))));
        let no_autocomplete = [chrome_field(7, "", "totp_code", "number", "")];
        assert_eq!(found(&no_autocomplete), Some((None, None, Some(7))));
    }

    /// A sign-up form: a new password and its repeat are not for a login.
    #[test]
    fn a_sign_up_form_is_not_filled_with_a_password() {
        let form = [
            chrome_field(1, "email", "email", "email", ""),
            chrome_field(2, "new-password", "pw", "password", ""),
            chrome_field(3, "new-password", "pw2", "password", ""),
        ];
        assert_eq!(found(&form), Some((Some(1), None, None)));
        let by_name = [
            chrome_field(1, "", "new_password", "password", ""),
            chrome_field(2, "", "password_confirmation", "password", ""),
            chrome_field(3, "", "repeatPassword", "text", ""),
        ];
        assert_eq!(found(&by_name), None);
        // A change-password form has the current one too.
        let change = [
            chrome_field(1, "current-password", "old", "password", ""),
            chrome_field(2, "new-password", "new", "password", ""),
        ];
        assert_eq!(found(&change), Some((None, Some(1), None)));
    }

    /// A field the page hides, as a honeypot for bots, isn't filled.
    #[test]
    fn a_field_the_page_hides_is_not_filled() {
        let mut hidden = chrome_field(1, "", "username", "text", "");
        hidden.attributes.retain(|a| a.name != "visibility");
        hidden.attributes.push(HtmlAttribute {
            name: "visibility".into(),
            value: "invisible".into(),
        });
        let form = [hidden, chrome_field(2, "", "username", "text", "")];
        assert_eq!(found(&form), Some((Some(2), None, None)));
        let hidden_type = [chrome_field(1, "", "username", "hidden", "")];
        assert_eq!(found(&hidden_type), None);
    }

    /// A WebView's password field reports `textWebPassword`.
    #[test]
    fn a_hidden_field_with_a_hint_does_not_outrank_a_visible_one() {
        let mut hidden = chrome_field(1, "username", "u", "text", "");
        hidden.attributes.retain(|a| a.name != "visibility");
        hidden.attributes.push(HtmlAttribute {
            name: "visibility".into(),
            value: "invisible".into(),
        });
        let form = [hidden, chrome_field(2, "username", "u", "text", "")];
        assert_eq!(found(&form), Some((Some(2), None, None)));
    }

    #[test]
    fn a_webview_password_field_by_its_input_type() {
        assert_eq!(
            found(&[typed(4, TEXT_WEB_PASSWORD)]),
            Some((None, Some(4), None))
        );
    }

    // Order of evidence.

    #[test]
    fn hints_beat_the_input_type_and_it_beats_the_attributes() {
        // A hint says username, whatever the type says.
        let by_hint = FormField {
            input_type: TEXT_PASSWORD,
            ..hinted(1, &["username"])
        };
        assert_eq!(found(&[by_hint]), Some((Some(1), None, None)));
        let by_type = FormField {
            input_type: TEXT_PASSWORD,
            ..attributed(1, &[("name", "username")])
        };
        assert_eq!(found(&[by_type]), Some((None, Some(1), None)));
    }

    #[test]
    fn a_hint_kpa_does_not_know_leaves_the_field_to_the_next_evidence() {
        let form = [FormField {
            input_type: TEXT_PASSWORD,
            ..hinted(1, &["creditCardNumber"])
        }];
        assert_eq!(found(&form), Some((None, Some(1), None)));
    }

    #[test]
    fn the_strongest_evidence_wins_among_fields_then_the_first() {
        let form = [
            attributed(1, &[("name", "user"), ("autocomplete", "username")]),
            typed(2, TEXT_EMAIL),
            hinted(3, &["username"]),
            hinted(4, &["username"]),
        ];
        assert_eq!(found(&form), Some((Some(3), None, None)));
        let form = [typed(5, TEXT_PASSWORD), typed(6, TEXT_PASSWORD)];
        assert_eq!(found(&form), Some((None, Some(5), None)));
    }

    #[test]
    fn a_form_with_none_of_them_has_no_answer() {
        assert_eq!(found(&[]), None);
        let form = [
            hinted(1, &["postalCode", "creditCardNumber"]),
            typed(2, TEXT),
            attributed(3, &[("name", "search"), ("type", "search")]),
            attributed(4, &[("name", "footprint")]),
            attributed(5, &[("name", "zip code"), ("type", "text")]),
        ];
        assert_eq!(found(&form), None);
    }

    #[test]
    fn a_word_is_read_in_a_name_in_any_case_and_spelling() {
        for name in [
            "userName",
            "user_name",
            "USER-ID",
            "j_username",
            "user[email]",
            "loginId",
            "identifier",
        ] {
            let form = [attributed(1, &[("name", name)])];
            assert_eq!(found(&form), Some((Some(1), None, None)), "{name}");
        }
        for name in ["pwd", "PassWd", "login_password", "user[password]"] {
            let form = [attributed(1, &[("name", name)])];
            assert_eq!(found(&form), Some((None, Some(1), None)), "{name}");
        }
        for name in [
            "emailOtp",
            "otp-code",
            "2fa_token",
            "mfa",
            "verification_code",
        ] {
            let form = [attributed(1, &[("name", name)])];
            assert_eq!(found(&form), Some((None, None, Some(1))), "{name}");
        }
    }

    // Limits.

    #[test]
    fn a_huge_form_is_read_up_to_its_limits() {
        let mut fields: Vec<FormField> = (0..MAX_FIELDS as u32).map(field).collect();
        fields.push(hinted(9999, &["username"]));
        assert_eq!(found(&fields), None);

        let long = "x".repeat(10_000);
        let late = format!("{long}password");
        assert_eq!(found(&[attributed(1, &[("name", &late)])]), None);
        let many = FormField {
            hints: vec!["x".into(); MAX_HINTS]
                .into_iter()
                .chain(["username".to_string()])
                .collect(),
            ..field(2)
        };
        assert_eq!(found(&[many]), None);
    }

    #[test]
    fn text_with_multibyte_characters_is_clipped_on_a_boundary() {
        let text = "é".repeat(MAX_TEXT + 5);
        assert_eq!(clip(&text).chars().count(), MAX_TEXT);
        assert_eq!(found(&[attributed(1, &[("name", &text)])]), None);
    }
}
