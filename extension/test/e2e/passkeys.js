// What a site does with the assertion of a passkey sign-in: the checks of
// WebAuthn's "verifying an authentication assertion", made by the test's own
// server so that the test has a second opinion on what kpa signed, as it has
// for a one-time code (totp.js).

const crypto = require('node:crypto');

const sha256 = (data) => crypto.createHash('sha256').update(data).digest();
const fromBase64url = (text) => Buffer.from(text, 'base64url');

// The flags of authenticator data: user present, user verified.
const USER_PRESENT = 0x01;
const USER_VERIFIED = 0x04;

// Checks `assertion`, as the page sent it (each value base64url), against the
// challenge the server issued, the origin and the site's id it serves, and
// the passkey it holds for the site: `{credential_id, user_handle?, public_key}`
// with the key as a PEM. Says why it isn't good, or `{ok: true}`.
function verifyAssertion({ assertion, challenge, origin, rpId, passkey }) {
  const clientDataJSON = fromBase64url(assertion.clientDataJSON);
  const clientData = JSON.parse(clientDataJSON.toString());
  if (clientData.type !== 'webauthn.get') {
    return { ok: false, why: `type ${clientData.type}` };
  }
  if (clientData.challenge !== challenge) {
    return { ok: false, why: 'the challenge isn\'t the one issued' };
  }
  if (clientData.origin !== origin) {
    return { ok: false, why: `origin ${clientData.origin}, not ${origin}` };
  }
  if (clientData.crossOrigin === true) {
    return { ok: false, why: 'crossOrigin' };
  }
  if (assertion.rawId !== passkey.credential_id) {
    return { ok: false, why: 'the credential isn\'t the site\'s' };
  }
  if (passkey.user_handle !== undefined && assertion.userHandle !== passkey.user_handle) {
    return { ok: false, why: 'the user handle isn\'t the site\'s' };
  }
  const authenticatorData = fromBase64url(assertion.authenticatorData);
  if (authenticatorData.length < 37) {
    return { ok: false, why: 'authenticator data is short' };
  }
  if (!authenticatorData.subarray(0, 32).equals(sha256(rpId))) {
    return { ok: false, why: 'the hash of the site\'s id isn\'t the one served' };
  }
  const flags = authenticatorData[32];
  if ((flags & USER_PRESENT) === 0 || (flags & USER_VERIFIED) === 0) {
    return { ok: false, why: `flags ${flags.toString(2)}` };
  }
  const signed = Buffer.concat([authenticatorData, sha256(clientDataJSON)]);
  const verifies = crypto.verify(
    'sha256',
    signed,
    { key: crypto.createPublicKey(passkey.public_key), dsaEncoding: 'der' },
    fromBase64url(assertion.signature),
  );
  return verifies ? { ok: true } : { ok: false, why: 'the signature doesn\'t verify' };
}

module.exports = { verifyAssertion };
