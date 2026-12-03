// The one-time code of a seed, made here and not by kpa, so the test has a
// second opinion on what a fill puts in a code field: RFC 6238 over HMAC-SHA1,
// 30 seconds, `digits` digits.

const crypto = require('node:crypto');

const BASE32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

function base32Decode(text) {
  let bits = '';
  for (const char of text.replace(/=+$/, '')) {
    bits += BASE32.indexOf(char).toString(2).padStart(5, '0');
  }
  const bytes = bits.match(/.{8}/g) || [];
  return Buffer.from(bytes.map((byte) => parseInt(byte, 2)));
}

function codeAt(secret, digits, step) {
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(step));
  const hmac = crypto.createHmac('sha1', base32Decode(secret)).update(counter).digest();
  const offset = hmac[hmac.length - 1] & 0x0f;
  const binary = hmac.readUInt32BE(offset) & 0x7fffffff;
  return String(binary % 10 ** digits).padStart(digits, '0');
}

// The codes that may be current while a fill is under way: those of the step
// before this one, this one and the next, since a step can end between the
// fill and the check.
function currentCodes(secret, digits, now = Date.now()) {
  const step = Math.floor(now / 30000);
  return [step - 1, step, step + 1].map((each) => codeAt(secret, digits, each));
}

module.exports = { currentCodes, codeAt };
