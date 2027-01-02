#!/usr/bin/env sh
# Builds throwaway .kdbx fixtures for the test suite using keepassxc-cli
# (expected on PATH — not a Cargo dependency). Every test runs against these
# fixtures, never a real database.
#
# Idempotent-ish: if $OUT already has the fixtures, does nothing, so
# `cargo test` re-runs stay fast. Delete $OUT (or just `/tests/fixtures`)
# to force a rebuild after changing this script.
set -eu

OUT="${1:-$(dirname "$0")/fixtures}"
mkdir -p "$OUT"

PASSWORD_DB="$OUT/fixture.kdbx"
KEYFILE_DB="$OUT/fixture-kf.kdbx"
KEYFILE="$OUT/fixture-kf.keyx"
KDBX4_DB="$OUT/fixture-kdbx4.kdbx"
HOSTILE_DB="$OUT/fixture-hostile.kdbx"
FIELDS_DB="$OUT/fixture-fields.kdbx"
SSH_DB="$OUT/fixture-ssh.kdbx"
SSH_KDBX3_DB="$OUT/fixture-ssh-kdbx3.kdbx"
PASSKEYS_DB="$OUT/fixture-passkeys.kdbx"
ICONS_DB="$OUT/fixture-icons.kdbx"
ORDER_ALL_DB="$OUT/fixture-order-all.kdbx"
ORDER_ONE_DB="$OUT/fixture-order-one.kdbx"
# The keys of the passkeys that sign in through the browser socket's tests, one
# file each (`es256`, `eddsa`, `rs256`), which check a signature with them.
PASSKEY_KEYS_DIR="$OUT/passkey-keys"

if [ -f "$PASSWORD_DB" ] && [ -f "$KEYFILE_DB" ] && [ -f "$KEYFILE" ] && [ -f "$KDBX4_DB" ] && [ -f "$HOSTILE_DB" ] && [ -f "$FIELDS_DB" ] && [ -f "$SSH_DB" ] && [ -f "$SSH_KDBX3_DB" ] && [ -f "$PASSKEYS_DB" ] && [ -f "$ICONS_DB" ] && [ -f "$ORDER_ALL_DB" ] && [ -f "$ORDER_ONE_DB" ] && [ -f "$PASSKEY_KEYS_DIR/rs256" ]; then
    exit 0
fi

# Some fixture is missing, so rebuild all of them: keepassxc-cli's db-create
# refuses to overwrite an existing file, so a partial set can't be topped up.
rm -f "$PASSWORD_DB" "$KEYFILE_DB" "$KEYFILE" "$KDBX4_DB" "$HOSTILE_DB" "$FIELDS_DB" "$SSH_DB" "$SSH_KDBX3_DB" "$PASSKEYS_DB" "$ICONS_DB" "$ORDER_ALL_DB" "$ORDER_ONE_DB"
rm -rf "$PASSKEY_KEYS_DIR"

# Password-only db with one group and one entry. keepassxc-cli's interactive
# prompts are fed over stdin since there's no non-interactive password flag.
#
# Note this is a KDBX3 database, not KDBX4: keepassxc-cli 2.7.12's
# `db-create` has no flag to choose the format (verified against its
# `--help`), and defaults to AES-KDF, which implies KDBX3. See
# `fixture-kdbx4.kdbx` below for the KDBX4 case.
printf 'testpass123\ntestpass123\n' | keepassxc-cli db-create -p -q "$PASSWORD_DB"
printf 'testpass123\n' | keepassxc-cli mkdir -q "$PASSWORD_DB" Web
printf 'testpass123\nentrypass1\n' |
    keepassxc-cli add -p -u alice --url https://example.com "$PASSWORD_DB" Web/Example

# Keyfile-only db (no password), for the keyfile test case.
keepassxc-cli db-create -q --set-key-file "$KEYFILE" "$KEYFILE_DB" </dev/null

# A genuine KDBX4 database (pykeepass writes KDBX4 unconditionally, unlike
# keepassxc-cli here), with the same shape as the password-only fixture
# above, so databases/file.rs is exercised against both formats `keepass` claims to
# support rather than just the one keepassxc-cli happens to default to.
python3 - "$KDBX4_DB" <<'PYEOF'
import sys
from pykeepass import create_database

path = sys.argv[1]
kp = create_database(path, password="testpass123")
group = kp.add_group(kp.root_group, "Web")
kp.add_entry(group, "Example", "alice", "entrypass1", url="https://example.com")
kp.save()
PYEOF

# Entry text that a terminal would act on: C1 controls (CSI, OSC, ST),
# DEL, and bidi overrides and isolates. XML 1.0 allows these, so they
# survive into the file. C0 controls don't, which is why none appear here.
python3 - "$HOSTILE_DB" <<'PYEOF'
import sys
from pykeepass import create_database

path = sys.argv[1]
kp = create_database(path, password="testpass123")
group = kp.add_group(kp.root_group, "Web\u009b0m")
kp.add_entry(
    group,
    "A\u009d0;PWNED\u009cB\u007fC‮DCBA‬⁧E⁩​  \u0085",
    "alice‮",
    "entrypass1",
    url="https://example.com",
)
kp.save()
PYEOF

# Custom (user-defined) fields, a custom field colliding
# case-insensitively with a built-in name, and a valid `otp` field — for
# `list`'s `fields` array and `copy`'s `totp`/custom-field/collision
# cases. The otpauth:// URL and secret are the `keepass` crate's own test
# vector (`db/otp.rs`'s `kdbx4_otp_tests::totp_default`), reused here
# rather than a fresh one, so the generated code is independently
# checkable.
python3 - "$FIELDS_DB" <<'PYEOF'
import sys
from pykeepass import create_database

path = sys.argv[1]
kp = create_database(path, password="testpass123")
group = kp.add_group(kp.root_group, "Web")
entry = kp.add_entry(group, "Example", "alice", "entrypass1", url="https://example.com")
entry.set_custom_property("api-key", "abc123")
# A custom field whose key collides, case-insensitively, with a built-in
# name — legal in KeePass (keys are exact-case), and distinct from the
# entry's real `Password` field above.
entry.set_custom_property("PASSWORD", "not-the-real-password")
entry.otp = "otpauth://totp/KeePassXC:none?secret=JBSWY3DPEHPK3PXP&period=30&digits=6&issuer=KeePassXC"

no_otp = kp.add_entry(group, "NoOtp", "bob", "entrypass2")

bad_otp = kp.add_entry(group, "BadOtp", "carol", "entrypass3")
bad_otp.otp = "not an otpauth url"

kp.save()
PYEOF

# SSH agent fixtures (`crates/kpa/src/ssh/keys.rs`): an Ed25519 key, an ECDSA
# key, an RSA key, and two keys that must be skipped, a passphrase-protected
# one and a PEM-format one — one entry each, plus one more Ed25519 key
# reachable only through history and one only through the recycle bin, to
# check both are ignored. Generated fresh each run, like the rest of $OUT: none of this is
# committed.
SSH_KEYS_DIR=$(mktemp -d)
trap 'rm -rf "$SSH_KEYS_DIR"' EXIT

ssh-keygen -q -t ed25519 -N '' -C '' -f "$SSH_KEYS_DIR/ed25519"
ssh-keygen -q -t ecdsa -b 256 -N '' -C '' -f "$SSH_KEYS_DIR/ecdsa"
ssh-keygen -q -t ed25519 -N 'correct-horse-battery-staple' -C '' -f "$SSH_KEYS_DIR/encrypted"
ssh-keygen -q -t rsa -b 3072 -N '' -C '' -f "$SSH_KEYS_DIR/rsa"
# `-m PEM`: the old PKCS#1 format, not the OpenSSH one `ssh::keys` reads.
ssh-keygen -q -t rsa -b 2048 -N '' -C '' -m PEM -f "$SSH_KEYS_DIR/pem"
ssh-keygen -q -t ed25519 -N '' -C '' -f "$SSH_KEYS_DIR/ed25519-history"
ssh-keygen -q -t ed25519 -N '' -C '' -f "$SSH_KEYS_DIR/ed25519-recycled"

python3 - "$SSH_DB" "$SSH_KEYS_DIR" <<'PYEOF'
import sys
from pykeepass import create_database

path, keys_dir = sys.argv[1], sys.argv[2]


def read(name):
    with open(f"{keys_dir}/{name}", "rb") as f:
        return f.read()


kp = create_database(path, password="testpass123")
group = kp.add_group(kp.root_group, "SSH")

entry = kp.add_entry(group, "Ed25519", "", "")
entry.add_attachment(kp.add_binary(read("ed25519")), "id_ed25519")

entry = kp.add_entry(group, "Ecdsa", "", "")
entry.add_attachment(kp.add_binary(read("ecdsa")), "id_ecdsa")

entry = kp.add_entry(group, "Encrypted", "", "")
entry.add_attachment(kp.add_binary(read("encrypted")), "id_encrypted")

entry = kp.add_entry(group, "Rsa", "", "")
entry.add_attachment(kp.add_binary(read("rsa")), "id_rsa")

entry = kp.add_entry(group, "Pem", "", "")
entry.add_attachment(kp.add_binary(read("pem")), "id_rsa_pem")

# Held only in history: the snapshot below captures the attachment, then
# it's removed from the live entry, leaving only a historical revision
# that holds it — `ssh::keys::scan` must not look there.
entry = kp.add_entry(group, "Historical", "", "")
entry.add_attachment(kp.add_binary(read("ed25519-history")), "id_ed25519_history")
entry.save_history()
attachment = next(a for a in entry.attachments if a.filename == "id_ed25519_history")
entry.delete_attachment(attachment)

# Held only in the recycle bin.
entry = kp.add_entry(group, "Recycled", "", "")
entry.add_attachment(kp.add_binary(read("ed25519-recycled")), "id_ed25519_recycled")
recycle_bin = kp._create_or_get_recyclebin_group()
kp.move_entry(entry, recycle_bin)

kp.save()
PYEOF

# Two SSH keys on two entries of a KDBX3 database (keepassxc-cli's `db-create`
# writes KDBX3, see above), which pools the attachments in the file's
# metadata and has each entry point at one by number. A reader that loses
# the numbers serves one key under every entry.
printf 'testpass123\ntestpass123\n' | keepassxc-cli db-create -p -q "$SSH_KDBX3_DB"
for title in EntryA EntryB; do
    printf 'testpass123\nentrypass1\n' | keepassxc-cli add -q -p "$SSH_KDBX3_DB" "$title"
done
printf 'testpass123\n' |
    keepassxc-cli attachment-import -q "$SSH_KDBX3_DB" EntryA id_ed25519 "$SSH_KEYS_DIR/ed25519"
printf 'testpass123\n' |
    keepassxc-cli attachment-import -q "$SSH_KDBX3_DB" EntryB id_ecdsa "$SSH_KEYS_DIR/ecdsa"

# Passkey fixtures (`crates/kpa-core/src/passkeys/`): entries as a KeePass client writes a
# passkey, with throwaway PKCS#8 keys made here: an ES256, an EdDSA and an
# RS256 passkey (the last in an older client's attribute names, with its key
# as bare base64 in one line and not marked protected), a passkey on a login
# entry, one whose site id is protected, and four entries that are not served:
# an ECDSA P-384 key, an RSA key of 1024 bits, a site id that is an IP address,
# and one in the recycle bin; one more passkey is reachable only through
# history. Generated fresh each run, like the rest of $OUT: none of this is
# committed.
for key in es256 eddsa rs256 p384 rsa1024 history recycled; do
    case $key in
        es256) type='ecdsa -b 256' ;;
        eddsa) type='ed25519' ;;
        rs256) type='rsa -b 2048' ;;
        p384) type='ecdsa -b 384' ;;
        rsa1024) type='rsa -b 1024' ;;
        history | recycled) type='ecdsa -b 256' ;;
    esac
    # shellcheck disable=SC2086
    ssh-keygen -q -t $type -N '' -C '' -m PKCS8 -f "$SSH_KEYS_DIR/passkey-$key"
done
mkdir -p "$PASSKEY_KEYS_DIR"
for key in es256 eddsa rs256; do
    cp "$SSH_KEYS_DIR/passkey-$key" "$PASSKEY_KEYS_DIR/$key"
done

python3 - "$PASSKEYS_DB" "$SSH_KEYS_DIR" <<'PYEOF'
import base64
import sys
from pykeepass import create_database

path, keys_dir = sys.argv[1], sys.argv[2]


def key(name):
    with open(f"{keys_dir}/passkey-{name}", "r") as f:
        return f.read()


def bare(pem):
    return "".join(line for line in pem.splitlines() if not line.startswith("-----"))


def b64url(raw):
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


kp = create_database(path, password="testpass123")
group = kp.add_group(kp.root_group, "Passkeys")


def passkey(entry, site, name, pem, username=None, older=False, protect_site=False, protect_key=True):
    """A client's attributes: the ids and the key protected."""
    entry.set_custom_property("KPEX_PASSKEY_RELYING_PARTY", site, protect=protect_site)
    id_name = "KPEX_PASSKEY_GENERATED_USER_ID" if older else "KPEX_PASSKEY_CREDENTIAL_ID"
    entry.set_custom_property(id_name, b64url(f"credential-id-{name}".encode()), protect=True)
    entry.set_custom_property("KPEX_PASSKEY_USER_HANDLE", b64url(f"user-handle-{name}".encode()), protect=True)
    entry.set_custom_property("KPEX_PASSKEY_PRIVATE_KEY_PEM", pem, protect=protect_key)
    if username:
        entry.set_custom_property("KPXC_PASSKEY_USERNAME" if older else "KPEX_PASSKEY_USERNAME", username)


# A login that is also a passkey, ES256: its password, its one-time-password
# seed and its passkey's key are three fields of one entry.
entry = kp.add_entry(group, "GitHub", "alice@example.org", "pw-github", url="https://github.com")
entry.otp = "otpauth://totp/Example:none?secret=JBSWY3DPEHPK3PXP&period=30&digits=6&issuer=Example"
passkey(entry, "github.com", "github", key("es256"), username="alice")
entry.set_custom_property("KPEX_PASSKEY_FLAG_BE", "1")
entry.set_custom_property("KPEX_PASSKEY_FLAG_BS", "1")

# EdDSA, with no username of its own: the entry's is the account.
entry = kp.add_entry(group, "Git host", "alice-ci", "")
passkey(entry, "git.example.org", "githost", key("eddsa"))
entry.set_custom_property("KPEX_PASSKEY_FLAG_BE", "true")
entry.set_custom_property("KPEX_PASSKEY_FLAG_BS", "false")

# RS256, in an older client's names, with the key as bare base64 in one line and
# not marked protected.
entry = kp.add_entry(group, "Mail", "", "")
passkey(entry, "mail.example.net", "mail", bare(key("rs256")), username="carol", older=True, protect_key=False)

# A site id the user marked protected, which no listing shows.
entry = kp.add_entry(group, "Hidden site", "", "")
passkey(entry, "hidden.example.org", "hidden", key("es256"), username="dave", protect_site=True)

# Not served.
entry = kp.add_entry(group, "Old forum", "", "")
passkey(entry, "forum.example.com", "forum", key("p384"), username="erin")

entry = kp.add_entry(group, "Tiny", "", "")
passkey(entry, "tiny.example.com", "tiny", key("rsa1024"), username="frank")

entry = kp.add_entry(group, "Router", "", "")
passkey(entry, "192.168.1.1", "router", key("es256"), username="admin")

# Held only in history: the snapshot captures the passkey, then it is taken
# off the live entry, so a scan must not look there.
entry = kp.add_entry(group, "Historical", "", "")
passkey(entry, "history.example.com", "history", key("history"), username="gina")
entry.save_history()
for name in (
    "KPEX_PASSKEY_RELYING_PARTY",
    "KPEX_PASSKEY_CREDENTIAL_ID",
    "KPEX_PASSKEY_USER_HANDLE",
    "KPEX_PASSKEY_PRIVATE_KEY_PEM",
    "KPEX_PASSKEY_USERNAME",
):
    entry.delete_custom_property(name)

# Held only in the recycle bin.
entry = kp.add_entry(group, "Recycled", "", "")
passkey(entry, "recycled.example.com", "recycled", key("recycled"), username="hank")
recycle_bin = kp._create_or_get_recyclebin_group()
kp.move_entry(entry, recycle_bin)

# An ordinary login, which is no passkey.
entry = kp.add_entry(group, "Plain login", "ivan", "pw-plain", url="https://plain.example.com")

kp.save()
PYEOF

# Icon fixtures (`crates/kpa/src/icons/`): standard, default, custom (shared by two
# entries), and entries whose custom icon must not be served (SVG, over 256
# pixels, over 64 KiB, dangling), and entries whose protected title or URL
# keeps their icon out. pykeepass has no custom-icon API, so the icons are
# written into the XML directly.
python3 - "$ICONS_DB" <<'PYEOF'
import base64
import struct
import sys
import uuid
import zlib

from lxml import etree
from pykeepass import create_database

path = sys.argv[1]


def png(side, pad=0):
    def chunk(kind, data):
        body = kind + data
        return struct.pack(">I", len(data)) + body + struct.pack(">I", zlib.crc32(body))

    header = struct.pack(">IIBBBBB", side, side, 8, 2, 0, 0, 0)
    raw = b"".join(b"\x00" + b"\x10\x20\x30" * side for _ in range(side))
    data = (
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", header)
        + chunk(b"IDAT", zlib.compress(raw))
        + chunk(b"IEND", b"")
    )
    return data + b"\x00" * pad


kp = create_database(path, password="testpass123")
group = kp.add_group(kp.root_group, "Web")
icons = {}


def custom(name, data):
    icons[name] = (str(uuid.uuid4()), data)
    return icons[name][0]


def entry(title, icon_id=None, custom_icon=None, url=None):
    e = kp.add_entry(group, title, "alice", "pw", url=url)
    element = e._element
    e.icon = str(icon_id if icon_id is not None else 0)
    if custom_icon is not None:
        sibling = etree.Element("CustomIconUUID")
        sibling.text = base64.b64encode(uuid.UUID(custom_icon).bytes).decode()
        element.find("IconID").addnext(sibling)
    return e


good = custom("good", png(16))
entry("Plain")
entry("Default key", icon_id=0)
entry("Standard", icon_id=5)
entry("Custom", icon_id=0, custom_icon=good)
entry("Shared", icon_id=0, custom_icon=good)
entry("Svg", custom_icon=custom("svg", b'<svg xmlns="http://www.w3.org/2000/svg"/>'))
entry("Wide", custom_icon=custom("wide", png(300)))
entry("Heavy", custom_icon=custom("heavy", png(16, pad=70000)))
entry("Dangling", icon_id=7, custom_icon=str(uuid.uuid4()))
# A custom icon that no entry names.
custom("unused", png(8))

hidden_title = entry("Hidden title", icon_id=5, custom_icon=good)
hidden_url = entry("Hidden url", icon_id=5, custom_icon=good, url="https://hidden.example.com")
for e, key in ((hidden_title, "Title"), (hidden_url, "URL")):
    for string in e._element.findall("String"):
        if string.find("Key").text == key:
            string.find("Value").set("Protected", "True")

meta = kp.tree.getroot().find("Meta")
holder = meta.find("CustomIcons")
if holder is None:
    holder = etree.SubElement(meta, "CustomIcons")
for icon_id, data in icons.values():
    icon = etree.SubElement(holder, "Icon")
    etree.SubElement(icon, "UUID").text = base64.b64encode(uuid.UUID(icon_id).bytes).decode()
    etree.SubElement(icon, "Data").text = base64.b64encode(data).decode()

kp.save()
PYEOF

# Entries as pykeepass writes one it edits (`docs/audits/2026-12-26.md` F-06):
# `save_history` puts the earlier version in a <History> element, and a field
# set afterwards removes its <String> and appends a new one after <History>,
# so the strings of an edited entry stand on both sides of it. The protected
# values of a file are one stream cipher's output, in the order they stand in
# the XML, so a reader that takes the history's values before the strings'
# serves wrong ones. Each database has the edited entry and one after it,
# which must read right too: `fixture-order-all.kdbx` has every string of the
# entry set again, `fixture-order-one.kdbx` only its password.
python3 - "$ORDER_ALL_DB" "$ORDER_ONE_DB" <<'PYEOF'
import sys
from pykeepass import create_database, PyKeePass

for path, all_strings in ((sys.argv[1], True), (sys.argv[2], False)):
    kp = create_database(path, password="testpass123")
    group = kp.add_group(kp.root_group, "Web")
    kp.add_entry(group, "Bank", "alice", "old-password-1", url="https://bank.example.com")
    kp.add_entry(group, "Next", "bob", "next-password")
    kp.save()
    # Reopened, so the entries are read back as a client's edit finds them.
    kp = PyKeePass(path, password="testpass123")
    entry = kp.find_entries(title="Bank", first=True)
    entry.save_history()
    if all_strings:
        entry.title = "Bank"
        entry.username = "alice"
        entry.url = "https://bank.example.com"
    entry.password = "new-password-2"
    kp.save()
PYEOF
