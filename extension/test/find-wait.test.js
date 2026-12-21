const assert = require('node:assert/strict');
const { test } = require('node:test');
const { waitUntil } = require('./find/wait');

test('waitUntil retries through refusals and returns the first answer', async () => {
  let tries = 0;
  const value = await waitUntil(async () => {
    if (++tries < 3) {
      throw new Error('fetch failed');
    }
    return tries < 4 ? undefined : 'up';
  }, { what: 'chromium', timeout: 5000, interval: 1 });
  assert.equal(value, 'up');
  assert.equal(tries, 4);
});

test('waitUntil gives up at the deadline and says what never answered', async () => {
  await assert.rejects(
    waitUntil(async () => { throw new Error('fetch failed'); }, { what: 'chromium', timeout: 30, interval: 5 }),
    /chromium never answered in 0.03s \(last try: fetch failed\)/,
  );
});

test('waitUntil stops at once when the browser is gone', async () => {
  let tries = 0;
  await assert.rejects(
    waitUntil(async () => { tries++; }, { what: 'chromium', timeout: 5000, interval: 1, gone: () => (tries >= 2 ? 'exited with 1' : null) }),
    /chromium exited with 1/,
  );
});
