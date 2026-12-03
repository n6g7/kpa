// The end-to-end test makes the one-time code itself, as a second opinion on
// kpa's: RFC 6238's own test vectors say that opinion is a sound one.

const assert = require('node:assert/strict');
const { test } = require('node:test');
const { codeAt, currentCodes } = require('./e2e/totp');

// The RFC's secret, the ASCII digits `12345678901234567890`, in base32.
const SECRET = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ';

test('the codes of RFC 6238 appendix B for HMAC-SHA1', () => {
  const vectors = [
    [59, '94287082'],
    [1111111109, '07081804'],
    [1111111111, '14050471'],
    [1234567890, '89005924'],
    [2000000000, '69279037'],
  ];
  for (const [seconds, code] of vectors) {
    assert.equal(codeAt(SECRET, 8, Math.floor(seconds / 30)), code, `at ${seconds}`);
  }
});

test('a code of fewer digits is the end of the longer one', () => {
  assert.equal(codeAt(SECRET, 6, 1), '287082');
});

test('the codes that may be current are those of the steps around now', () => {
  const now = 1111111111 * 1000;
  assert.deepEqual(currentCodes(SECRET, 8, now), [
    codeAt(SECRET, 8, 37037036),
    codeAt(SECRET, 8, 37037037),
    codeAt(SECRET, 8, 37037038),
  ]);
});
