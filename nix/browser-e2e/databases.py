"""The databases of the end-to-end test (nix/browser-e2e-check.nix): made-up
logins for made-up hosts, with a throwaway password.

`personal` is unlocked by the test before the browsers run, and `work` stays
locked until a pick of the popup unlocks it. It holds one passkey, for
`pass.localhost`, with a throwaway key made here; `passkeys.json` in the
directory says what a site needs to check its assertions (the credential's id
and the public key), which the test's server reads.

    python3 databases.py <directory> <password>
"""

import base64
import json
import os
import sys

from Cryptodome.PublicKey import ECC
from pykeepass import create_database


def b64url(raw):
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")

directory, password = sys.argv[1], sys.argv[2]

# The seed of `Shop`'s one-time code: a made-up one, and the test makes the
# code from it on its own (extension/test/e2e/totp.js).
OTP = "otpauth://totp/Shop:alice?secret=JBSWY3DPEHPK3PXP&digits=6&period=30&issuer=Shop"

personal = create_database(f"{directory}/personal.kdbx", password=password)
shop = personal.add_entry(personal.root_group, "Shop", "alice", "hunter2", url="http://shop.localhost")
shop.otp = OTP
# Saved for the site's `https` pages: an `http` page of it gets no login.
personal.add_entry(personal.root_group, "Secure", "bob", "pw-secure", url="https://secure.localhost")
# No URL at all: no page's logins list it, and only a search finds it.
personal.add_entry(personal.root_group, "Bare account", "dana", "pw-bare")
# Two logins for one site, which a sign-in over two pages offers the one picked
# on the first page on the second.
personal.add_entry(personal.root_group, "Inn guest", "frank", "pw-inn-guest", url="http://inn.localhost")
personal.add_entry(personal.root_group, "Inn staff", "gina", "pw-inn-staff", url="http://inn.localhost")

# A passkey as a KeePass client writes it: an ES256 key as PKCS#8, and the ids and
# the key marked protected.
PASSKEY_SITE = "pass.localhost"
passkey_key = ECC.generate(curve="P-256")
credential_id = os.urandom(16)
user_handle = os.urandom(16)
passkey = personal.add_entry(personal.root_group, "Pass site", "", "")
passkey.set_custom_property("KPEX_PASSKEY_RELYING_PARTY", PASSKEY_SITE)
passkey.set_custom_property("KPEX_PASSKEY_CREDENTIAL_ID", b64url(credential_id), protect=True)
passkey.set_custom_property("KPEX_PASSKEY_USER_HANDLE", b64url(user_handle), protect=True)
passkey.set_custom_property(
    "KPEX_PASSKEY_PRIVATE_KEY_PEM", passkey_key.export_key(format="PEM", use_pkcs8=True), protect=True
)
passkey.set_custom_property("KPEX_PASSKEY_USERNAME", "alice")
with open(f"{directory}/passkeys.json", "w") as out:
    json.dump(
        {
            PASSKEY_SITE: {
                "credential_id": b64url(credential_id),
                "user_handle": b64url(user_handle),
                "public_key": passkey_key.public_key().export_key(format="PEM"),
            }
        },
        out,
    )

work = create_database(f"{directory}/work.kdbx", password=password)
work.add_entry(work.root_group, "Work shop", "carol", "pw-work", url="http://work.localhost")


def keep_strings_together(database):
    """pykeepass appends a <String> added after an entry's creation behind its
    <AutoType>, and kpa's reader takes only a run of consecutive <String>s as
    an entry's fields, as a KeePass client writes them. Moving <AutoType> back
    to the end of each entry keeps them one run."""
    for entry in database.entries:
        auto_type = entry._element.find("AutoType")
        if auto_type is not None:
            entry._element.remove(auto_type)
            entry._element.append(auto_type)


for database in (personal, work):
    keep_strings_together(database)
    database.save()
