//! Passkeys for the tests that sign in through the browser socket: throwaway
//! PKCS#8 keys of each algorithm, written into a database the way a KeePass
//! client writes a passkey, and the check a site makes of what comes back.
//! The keys were made for these tests and protect nothing.

use std::path::{Path, PathBuf};

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use serde_json::Value;
use sha2::{Digest, Sha256};
use signature::Verifier as _;

use super::{BrowserSocket, InProcessDaemon, LoginEntry, ask_line, start_browser, write_login_db};

/// What a passkey's key signs with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Algorithm {
    Es256,
    EdDsa,
    Rs256,
}

const ES256_KEY: &str = r"-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgpEE4RtC8uz+sg2A+
SlAajvP87p7YwEXV91U1UKnat6uhRANCAASmyx7baigLW1I66739I6SH3cpV8Y9Y
PVOd3Ai8KTghesQFLjDuwvl1uyXY447dzyh0kFGNfHeWpS8u2CLx4XCg
-----END PRIVATE KEY-----";

const EDDSA_KEY: &str = r"-----BEGIN PRIVATE KEY-----
MC4CAQAwBQYDK2VwBCIEIO0iizOhlSKqABwa8gY0aJ4fLAzkLmIkFerInFkbj8d7
-----END PRIVATE KEY-----";

const RS256_KEY: &str = r"-----BEGIN PRIVATE KEY-----
MIIEugIBADANBgkqhkiG9w0BAQEFAASCBKQwggSgAgEAAoIBAQCa2R/cepNGfDlP
uMpFI5vWZz87WexC0h9JHtlImF0zQKpfzJL0qpcTmldJ9rNFCR5wA/vLWwwvzLN5
tJR9/AM+0LbZTzAJCk6viWRL9hpcZRlRGXnOX2lR/Lit8TvenGq7cieiRQ6qnYRU
pGzgUYE8spgicVk5I9xoohY47h2wcnkyTrqGEAcwLE2wIIrlEC0H93mIlcWeFCVi
/zg2y+owyzPi4K2sed9Ohh3WxV8oftJ/a316ACnZqvWZLKxg10617NDoUDQcNioV
verQC+NXm5M1I1b9dL4+scmmKOIuBpLp4fRqj0s7YlzOkCsic5FarHuxeVJ0DkS2
/l03Xuc5AgMBAAECgf9OofOMArLHGE4CLdSJR4vbVJLHkOJpDErW1tOACd9KJ4xd
GYWGuRn+2mF5Lc3bQMY0G9HBcnq9yzVYmFrPnyoGu/YeZBgAfzt16E8GQ/Me+Dfi
9wzjv4+8Epm1usqsQMHybgWyYV8RROvuD5E6WClIqWiYFPc6DPvgJm8ieciZ0L2C
qPrUYNvE7iY5y50ezZaiOSQrDbArl7ehtQzGRcX+RkcDgLtPUqLDexQDh08g1z9w
3/2+1niBJqkRbX61zcwhVLljznPhPIBF/vpXTV0HVdTe7O+5MR0uL6vMghuXoCUF
dF8UCmOljNk5FcQedVXGEyVWzlBReRQaH5skfAECgYEAyNUdxGBo3y/MccTv/9s4
D9svgmxQTF+/PRLhjwP9B6Eex12qGnZfLZIL5nP4SWVjdH054YVwmBT3onczS/Zm
1mXk22s4ARQSh70QMIHsmZMijdqXlXnqukKvQVOiE5kp0trrFqsjFsnllZYFp4v0
EyFNuc8QYFE2SjesXOYR4EECgYEAxWJPgP+IQ0euyeNr76KflHAbHbltJCA9f4CC
uADxQI+UQplWlYykpcAvsnk8sgHTu/oTOEWi1gR19C2drunZzxarsR2GyU+k2nNE
3RZuo7NX0b90gTh0rJrtKdQkh33BsvgfclwmXHGbT4thLoJdHz54hAXzecS9mN9q
NPaJyPkCgYB/MEEe2jPwjRP8RU39ircxi43GGpSsGcNCiY+iBFOeHlMgzdfp1Geo
s6Knu3BWA0j+QESE5/6LwlOmZ7lr9UvhojxTHc8lF7I4lusG3XGbPUyX7AUuHD0k
4xCc3bt6j/il2hEilRWu3ARzPMSt/HuCFghkkZd8eFJapHGbj/VoQQKBgG/yzEjL
pUsTcu0KUYN+ZqfX1WlMa7xblMWl633U+v+070++jD8Rn6hqkiLVZDlJk/8/XHtD
85ESwpuU66Py+hfcMdCogHPY+hTz35DNUj8CTsKlpbxMetASpoRcz8MQ7jVFSQCh
hxhTTtUUpi+svIgl9FBc17SugyIbRK95TLhxAoGAMRq2i+O40Xe1UNhGxkX7QuB/
mGOK7gCxohKx1vPO9jkm2hddHjh0TFhZVDFo4A7MGXQ7fvR2jdIjji3QNEvk8CAf
bpoMtCeUPGhXb2XeWW5Hm6cgP7rhb4B1O55v+dYQVKxmzUHJVGwZocdJHUQZD/BK
3yZj/A+I4BDGqlUqTso=
-----END PRIVATE KEY-----";

impl Algorithm {
    /// The key's PKCS#8, as the PEM text a client stores.
    pub fn pem(self) -> &'static str {
        match self {
            Algorithm::Es256 => ES256_KEY,
            Algorithm::EdDsa => EDDSA_KEY,
            Algorithm::Rs256 => RS256_KEY,
        }
    }

    fn der(self) -> Vec<u8> {
        let body: String = self
            .pem()
            .lines()
            .filter(|line| !line.starts_with("-----"))
            .collect();
        STANDARD.decode(body).expect("the key is base64")
    }
}

/// One passkey to write: an entry for `site` whose account is `account`, with
/// the credential id `id` and the user handle `user-handle-` and the account,
/// as a client writes them.
pub struct Passkey<'a> {
    pub account: &'a str,
    pub site: &'a str,
    pub id: &'a str,
    pub algorithm: Algorithm,
    /// The values of the backup-eligible and backed-up flags, if the client
    /// wrote them.
    pub flags: Option<(&'a str, &'a str)>,
}

impl Passkey<'_> {
    pub fn user_handle(&self) -> Vec<u8> {
        format!("user-handle-{}", self.account).into_bytes()
    }
}

/// Writes a real database to `path` that the fixtures' password opens, holding
/// `passkeys`, each on an entry titled `Entry of <account>`.
pub fn write_passkeys_db(path: &Path, passkeys: &[Passkey<'_>]) {
    let titles: Vec<String> = passkeys
        .iter()
        .map(|passkey| format!("Entry of {}", passkey.account))
        .collect();
    let fields: Vec<Vec<(&str, String)>> = passkeys
        .iter()
        .map(|passkey| {
            let mut fields = vec![
                ("KPEX_PASSKEY_RELYING_PARTY", passkey.site.to_string()),
                (
                    "KPEX_PASSKEY_CREDENTIAL_ID",
                    URL_SAFE_NO_PAD.encode(passkey.id),
                ),
                (
                    "KPEX_PASSKEY_USER_HANDLE",
                    URL_SAFE_NO_PAD.encode(passkey.user_handle()),
                ),
                ("KPEX_PASSKEY_USERNAME", passkey.account.to_string()),
                (
                    "KPEX_PASSKEY_PRIVATE_KEY_PEM",
                    passkey.algorithm.pem().to_string(),
                ),
            ];
            if let Some((eligible, backed_up)) = passkey.flags {
                fields.push(("KPEX_PASSKEY_FLAG_BE", eligible.to_string()));
                fields.push(("KPEX_PASSKEY_FLAG_BS", backed_up.to_string()));
            }
            fields
        })
        .collect();
    let borrowed: Vec<Vec<(&str, &str)>> = fields
        .iter()
        .map(|fields| {
            fields
                .iter()
                .map(|(key, value)| (*key, value.as_str()))
                .collect()
        })
        .collect();
    let entries: Vec<LoginEntry<'_>> = titles
        .iter()
        .zip(&borrowed)
        .map(|(title, fields)| LoginEntry { title, fields })
        .collect();
    write_login_db(path, &entries);
}

/// What a successful `passkey_sign_in` answered, decoded.
pub struct Answer {
    pub credential_id: Vec<u8>,
    pub client_data: Vec<u8>,
    pub authenticator_data: Vec<u8>,
    pub signature: Vec<u8>,
    pub user_handle: Vec<u8>,
}

impl Answer {
    /// The five fields of `answer`, each strictly base64url without padding.
    pub fn of(answer: &Value) -> Answer {
        assert_eq!(answer["ok"], true, "{answer}");
        let field = |name: &str| {
            let text = answer[name]
                .as_str()
                .unwrap_or_else(|| panic!("{name} in {answer}"));
            URL_SAFE_NO_PAD
                .decode(text)
                .unwrap_or_else(|_| panic!("{name} is not base64url: {text}"))
        };
        Answer {
            credential_id: field("credential_id"),
            client_data: field("client_data"),
            authenticator_data: field("authenticator_data"),
            signature: field("signature"),
            user_handle: field("user_handle"),
        }
    }

    /// Whether the signature is the key's over the authenticator data and the
    /// hash of the client data, as a site checks it: ASN.1 DER for ES256, the
    /// raw 64 bytes for EdDSA, PKCS#1 v1.5 with SHA-256 for RS256.
    pub fn verifies(&self, algorithm: Algorithm) -> bool {
        let mut message = self.authenticator_data.clone();
        message.extend_from_slice(&Sha256::digest(&self.client_data));
        let der = algorithm.der();
        match algorithm {
            Algorithm::Es256 => {
                use p256::pkcs8::DecodePrivateKey as _;
                let key = p256::ecdsa::SigningKey::from_pkcs8_der(&der).expect("a key");
                p256::ecdsa::Signature::from_der(&self.signature).is_ok_and(|signature| {
                    p256::ecdsa::VerifyingKey::from(&key)
                        .verify(&message, &signature)
                        .is_ok()
                })
            }
            Algorithm::EdDsa => {
                use ed25519_dalek::pkcs8::DecodePrivateKey as _;
                let key = ed25519_dalek::SigningKey::from_pkcs8_der(&der).expect("a key");
                ed25519_dalek::Signature::from_slice(&self.signature)
                    .is_ok_and(|signature| key.verifying_key().verify(&message, &signature).is_ok())
            }
            Algorithm::Rs256 => {
                use rsa::pkcs8::DecodePrivateKey as _;
                let key = rsa::PrivateKey::from_pkcs8_der(&der).expect("a key");
                let public = rsa::pkcs1v15::VerifyingKey::<Sha256>::new(key.to_public_key());
                rsa::pkcs1v15::Signature::try_from(self.signature.as_slice())
                    .is_ok_and(|signature| public.verify(&message, &signature).is_ok())
            }
        }
    }
}

/// What the approval program does: it writes what it was asked (the lines on
/// its stdin, the message and the data) to files in `$D`, says it is up, waits
/// for as long as `$D/wait` exists, and prints what `$D/answer` holds.
const APPROVAL_PROGRAM: &str = r#"cat > "$D/lines"; printf %s "$KPA_PROMPT_MESSAGE" > "$D/message"; printf %s "$KPA_PROMPT_DATA" > "$D/data"; : > "$D/up"; while [ -e "$D/wait" ]; do sleep 0.05; done; cat "$D/answer""#;

/// An in-process daemon with the browser socket, and databases written to a
/// temp directory: `personal` and `work`, which serve passkeys, and `private`,
/// which serves logins only, each unlocked.
pub struct Setup {
    pub daemon: InProcessDaemon,
    pub socket: BrowserSocket,
    dir: tempfile::TempDir,
}

impl Setup {
    /// A daemon whose approval program answers what a test writes with
    /// [`Setup::answer`], whose connections come from the desktop, with every
    /// database unlocked.
    pub fn start(personal: &[Passkey<'_>], work: &[Passkey<'_>], private: &[Passkey<'_>]) -> Setup {
        Setup::configured(personal, work, private, "", true)
    }

    /// Like `start`, with `settings` as more of the `[passkeys]` table (an
    /// approval program of its own, if it sets one) and connections that come
    /// from the desktop only if `on_desktop`.
    pub fn configured(
        personal: &[Passkey<'_>],
        work: &[Passkey<'_>],
        private: &[Passkey<'_>],
        settings: &str,
        on_desktop: bool,
    ) -> Setup {
        let setup = Setup::locked(personal, work, private, settings, on_desktop);
        setup.unlock_all();
        setup
    }

    /// Like `configured`, with every database locked: for a test that
    /// captures the log, which must take the unlocks' lines too
    /// ([`Setup::unlock_all`]).
    pub fn locked(
        personal: &[Passkey<'_>],
        work: &[Passkey<'_>],
        private: &[Passkey<'_>],
        settings: &str,
        on_desktop: bool,
    ) -> Setup {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::create_dir(dir.path().join("prompt")).expect("the approval program's directory");
        let path = |name: &str| dir.path().join(format!("{name}.kdbx"));
        write_passkeys_db(&path("personal"), personal);
        write_passkeys_db(&path("work"), work);
        write_passkeys_db(&path("private"), private);
        let program = format!(
            "D={}; {APPROVAL_PROGRAM}",
            dir.path().join("prompt").display()
        );
        let default_program = if settings.contains("confirm_prompt =") {
            String::new()
        } else {
            format!("confirm_prompt = [\"/bin/sh\", \"-c\", {program:?}]\n")
        };
        let database = |name: &str, extra: &str| {
            format!(
                "[[database]]\nname = {name:?}\npath = {:?}\n{extra}\n",
                path(name).display().to_string()
            )
        };
        let config = kpa::config::Config::parse(&format!(
            "[passkeys]\n{default_program}{settings}\n\n{}{}{}",
            database("personal", "serve_passkeys = true"),
            database("work", "serve_passkeys = true"),
            database("private", ""),
        ))
        .expect("valid config");
        let daemon = InProcessDaemon::with_requester_on(config, on_desktop);
        let socket = start_browser(&daemon);
        Setup {
            daemon,
            socket,
            dir,
        }
    }

    pub fn unlock_all(&self) {
        for name in ["personal", "work", "private"] {
            self.daemon.unlock(name);
        }
    }

    fn file(&self, name: &str) -> PathBuf {
        self.dir.path().join("prompt").join(name)
    }

    /// What the approval program prints when it is asked: a line it was
    /// offered, or anything else.
    pub fn answer(&self, text: &str) {
        std::fs::write(self.file("answer"), text).expect("write the answer");
    }

    /// Makes the approval program wait, with its prompt up, until
    /// [`Setup::release`].
    pub fn hold(&self) {
        std::fs::write(self.file("wait"), "").expect("write the marker");
    }

    pub fn release(&self) {
        let _ = std::fs::remove_file(self.file("wait"));
    }

    /// Whether the approval program has been asked since the last
    /// [`Setup::forget`].
    pub fn asked(&self) -> bool {
        self.file("up").exists()
    }

    /// Waits for the approval program to be up. Panics instead of hanging.
    pub fn wait_until_asked(&self) {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
        while !self.asked() {
            assert!(
                std::time::Instant::now() < deadline,
                "the approval program was never started"
            );
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
    }

    pub fn forget(&self) {
        let _ = std::fs::remove_file(self.file("up"));
    }

    /// The question the approval program was asked last: its message, the
    /// lines on its stdin, and the JSON data.
    pub fn question(&self) -> (String, Vec<String>, Value) {
        let read = |name: &str| std::fs::read_to_string(self.file(name)).expect("asked");
        let lines = read("lines").lines().map(str::to_string).collect();
        let data = serde_json::from_str(&read("data")).expect("JSON data");
        (read("message"), lines, data)
    }

    /// A `passkey_sign_in` for `site` from the page at `origin`, which is
    /// also the tab, with these credential ids on the allow list, and the
    /// challenge `AQID`.
    pub fn sign_in(&self, origin: &str, site: &str, allow: &[&[u8]]) -> Value {
        self.sign_in_framed(origin, origin, site, allow)
    }

    pub fn sign_in_framed(
        &self,
        origin: &str,
        top_origin: &str,
        site: &str,
        allow: &[&[u8]],
    ) -> Value {
        let allow: Vec<String> = allow.iter().map(|id| URL_SAFE_NO_PAD.encode(id)).collect();
        ask_line(
            &self.socket.path,
            &serde_json::json!({
                "v": 3,
                "op": "passkey_sign_in",
                "origin": origin,
                "top_origin": top_origin,
                "site": site,
                "allow": allow,
                "challenge": "AQID",
            })
            .to_string(),
        )
    }
}
