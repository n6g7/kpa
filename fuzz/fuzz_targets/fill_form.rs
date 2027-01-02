#![no_main]

use kpa_android::frontends::fill::{FlatForm, FormField, HtmlAttribute, detect_fields};
use libfuzzer_sys::arbitrary::{Arbitrary, Result, Unstructured};
use libfuzzer_sys::fuzz_target;

// Exercises what the fill service decides of a flattened form
// (`kpa_android::frontends::fill`), which Kotlin builds from the form any app
// or page hands the system: the detection of the username, password and
// one-time code fields, and what the request is for (a listed browser's page
// or an app's package). The form is as hostile as an app can make it: any
// package, domain, hints, input type and attributes. It must only ever
// produce an answer or `None`, never a panic or an unbounded hang, and the
// fields it names are fields of the form.
fn text(u: &mut Unstructured) -> Result<String> {
    String::arbitrary(u)
}

fn form(u: &mut Unstructured) -> Result<FlatForm> {
    let mut fields = Vec::new();
    while u.arbitrary::<bool>()? && fields.len() < 64 {
        let mut hints = Vec::new();
        while u.arbitrary::<bool>()? && hints.len() < 20 {
            hints.push(text(u)?);
        }
        let mut attributes = Vec::new();
        while u.arbitrary::<bool>()? && attributes.len() < 20 {
            attributes.push(HtmlAttribute {
                name: text(u)?,
                value: text(u)?,
            });
        }
        fields.push(FormField {
            autofill_id: u.arbitrary()?,
            hints,
            input_type: u.arbitrary()?,
            attributes,
        });
    }
    Ok(FlatForm {
        package_name: text(u)?,
        web_scheme: Option::<String>::arbitrary(u)?,
        web_domain: Option::<String>::arbitrary(u)?,
        fields,
    })
}

fuzz_target!(|data: &[u8]| {
    let mut u = Unstructured::new(data);
    let Ok(form) = form(&mut u) else { return };
    let certificates: Vec<Vec<u8>> = Vec::arbitrary(&mut u).unwrap_or_default();

    if let Some(found) = detect_fields(form.clone()) {
        for id in [found.username, found.password, found.one_time_code]
            .into_iter()
            .flatten()
        {
            assert!(form.fields.iter().any(|field| field.autofill_id == id));
        }
    }
    let _ = form.target(&certificates);
});
