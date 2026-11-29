const assert = require('node:assert/strict');
const { test } = require('node:test');
const { loadPopup, settle } = require('./helpers');

function answering(answer) {
  return { ask: () => answer };
}

function loginsAnswer(logins, locked = []) {
  return { v: 1, ok: true, logins, locked };
}

test('asks the background for the active tab\'s logins', async () => {
  const popup = await loadPopup({ tabId: 12, ...answering(loginsAnswer([])) });
  assert.deepEqual(popup.sent, [{ type: 'logins', tabId: 12 }]);
});

test('one line per match: title, username and database', async () => {
  const popup = await loadPopup(answering(loginsAnswer([
    { db: 'personal', uuid: 'u1', title: 'Example', username: 'alice', has: ['username', 'password'] },
    { db: 'work', uuid: 'u2', title: 'Example SSO', username: 'bob', has: ['password'] },
  ])));
  assert.deepEqual(popup.logins(), [
    ['Example', 'alice', 'personal'],
    ['Example SSO', 'bob', 'work'],
  ]);
  assert.equal(popup.status(), '');
});

test('a field kpa left out is absent', async () => {
  const popup = await loadPopup(answering(loginsAnswer([
    { db: 'personal', uuid: 'u1', username: 'alice', has: ['username'] },
    { db: 'personal', uuid: 'u2', title: 'Titled', has: ['password'] },
    { db: 'work', uuid: 'u3', has: ['totp'] },
  ])));
  assert.deepEqual(popup.logins(), [['alice', 'personal'], ['Titled', 'personal'], ['work']]);
});

test('what kpa sends is shown as text, never as markup', async () => {
  const hostile = '<img src=x onerror=alert(1)>';
  // The fake DOM throws on any use of innerHTML, so this would fail there.
  const popup = await loadPopup(answering(loginsAnswer(
    [{ db: hostile, uuid: 'u1', title: hostile, username: hostile, has: ['password'] }],
    [hostile],
  )));
  assert.deepEqual(popup.logins(), [[hostile, hostile, hostile]]);
  assert.deepEqual(popup.locked(), [`Unlock ${hostile}`]);
});

test('an Unlock line per locked database, under the matches', async () => {
  const popup = await loadPopup(answering(loginsAnswer(
    [{ db: 'personal', uuid: 'u1', title: 'Example', username: 'alice', has: ['password'] }],
    ['work', 'archive'],
  )));
  assert.equal(popup.logins().length, 1);
  assert.deepEqual(popup.locked(), ['Unlock work', 'Unlock archive']);
  assert.equal(popup.status(), '');
});

test('no login for the site', async () => {
  const popup = await loadPopup(answering(loginsAnswer([])));
  assert.equal(popup.status(), 'No login for this site.');
  assert.deepEqual(popup.logins(), []);
  assert.deepEqual(popup.locked(), []);
});

test('no login in the unlocked databases, with locked ones to unlock', async () => {
  const popup = await loadPopup(answering(loginsAnswer([], ['work'])));
  assert.equal(popup.status(), 'No login for this site in an unlocked database.');
  assert.deepEqual(popup.locked(), ['Unlock work']);
});

const failures = [
  [{ v: 1, ok: false, error: 'unsupported_page' }, /http and https only/],
  [{ v: 1, ok: false, error: 'no_display' }, /can't fill here.*screen is locked/],
  [{ v: 1, ok: false, error: 'daemon_unreachable' }, /kpa is not reachable.*kpa serve/],
  [{ v: 1, ok: false, error: 'host_unavailable' }, /host is not installed/],
  [{ v: 1, ok: false, error: 'too_large' }, /kpa answered too_large\./],
  [{ v: 1, ok: false, error: 'io', detail: 'no clipboard' }, /kpa answered io: no clipboard/],
];

for (const [answer, text] of failures) {
  test(`${answer.error} says so, with nothing listed`, async () => {
    const popup = await loadPopup(answering(answer));
    assert.match(popup.status(), text);
    assert.deepEqual(popup.logins(), []);
    assert.deepEqual(popup.locked(), []);
  });
}

test('a host that isn\'t installed shows the browser\'s reason', async () => {
  const popup = await loadPopup(answering({
    v: 1,
    ok: false,
    error: 'host_unavailable',
    detail: 'Specified native messaging host not found.',
  }));
  assert.match(popup.status(), /not installed.*\(Specified native messaging host not found\.\)/);
});

test('a kpa on a newer protocol: update the extension', async () => {
  const popup = await loadPopup(answering({ v: 2, ok: false, error: 'version_mismatch', extension_v: 1 }));
  assert.match(popup.status(), /version 2.*this extension version 1: update the extension\.$/);
});

test('a kpa on an older protocol: update kpa', async () => {
  const popup = await loadPopup(answering({ v: 1, ok: false, error: 'version_mismatch', extension_v: 2 }));
  assert.match(popup.status(), /version 1.*this extension version 2: update kpa\.$/);
});

test('a background that fails is shown, not left blank', async () => {
  const popup = await loadPopup({
    ask: () => {
      throw new Error('Could not establish connection.');
    },
  });
  assert.equal(popup.status(), 'Something went wrong: Could not establish connection.');
});

test('picking Unlock asks for that database, and lists again once unlocked', async () => {
  let unlocked = false;
  const popup = await loadPopup({
    ask: (message) => {
      if (message.type === 'unlock') {
        unlocked = true;
        return { v: 1, ok: true };
      }
      return unlocked
        ? loginsAnswer([{ db: 'work', uuid: 'u1', title: 'Example', username: 'bob', has: ['password'] }])
        : loginsAnswer([], ['work']);
    },
  });
  popup.unlockButton(0).click();
  await settle();
  assert.deepEqual(popup.sent, [
    { type: 'logins', tabId: 7 },
    { type: 'unlock', tabId: 7, db: 'work' },
    { type: 'logins', tabId: 7 },
  ]);
  assert.deepEqual(popup.logins(), [['Example', 'bob', 'work']]);
  assert.deepEqual(popup.locked(), []);
});

test('while kpa asks for the password, the popup says so', async () => {
  const popup = await loadPopup({
    ask: (message) => (message.type === 'unlock' ? new Promise(() => {}) : loginsAnswer([], ['work'])),
  });
  popup.unlockButton(0).click();
  await settle();
  assert.equal(popup.status(), 'Waiting for the unlock prompt for work.');
});

const unlockFailures = [
  [{ v: 1, ok: false, error: 'prompt_cancelled' }, 'The unlock prompt for work was dismissed.'],
  [{ v: 1, ok: false, error: 'wrong_credentials' }, 'work did not open with what was entered.'],
  [
    { v: 1, ok: false, error: 'unlock_failed', db: 'work', detail: 'the database file could not be read' },
    'work could not be unlocked: the database file could not be read',
  ],
  [{ v: 1, ok: false, error: 'unlock_failed', db: 'work' }, 'work could not be unlocked.'],
  [{ v: 1, ok: false, error: 'unlock_in_progress' }, 'The unlock prompt for work is already open.'],
  [{ v: 1, ok: false, error: 'no_display' }, /can't fill here/],
  [{ v: 1, ok: false, error: 'daemon_unreachable' }, /not reachable/],
];

for (const [answer, text] of unlockFailures) {
  test(`an unlock that ends in ${answer.error} says so and keeps the Unlock line`, async () => {
    const popup = await loadPopup({
      ask: (message) => (message.type === 'unlock' ? answer : loginsAnswer([], ['work'])),
    });
    popup.unlockButton(0).click();
    await settle();
    if (typeof text === 'string') {
      assert.equal(popup.status(), text);
    } else {
      assert.match(popup.status(), text);
    }
    assert.deepEqual(popup.locked(), ['Unlock work']);
  });
}
