const assert = require('node:assert/strict');
const { test } = require('node:test');
const { loadPopup, settle } = require('./helpers');

function answering(answer) {
  return { ask: () => answer };
}

const COLORS = { username: '#1a73e8', password: '#e37400', totp: '#9334e6' };

// What the find script reports for a page with fields of these kinds.
function pageWith(...kinds) {
  return { signup: false, fields: kinds.map((kind) => ({ kind, color: COLORS[kind] })) };
}

function loginsAnswer(logins, locked = [], page = pageWith('username', 'password', 'totp')) {
  return { v: 1, ok: true, logins, locked, page, origin: 'https://example.com' };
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
    ['Example', 'alice', 'personal', 'username, password'],
    ['Example SSO', 'bob', 'work', 'password'],
  ]);
  assert.equal(popup.status(), '');
});

test('a field kpa left out is absent', async () => {
  const popup = await loadPopup(answering(loginsAnswer([
    { db: 'personal', uuid: 'u1', username: 'alice', has: ['username'] },
    { db: 'personal', uuid: 'u2', title: 'Titled', has: ['password'] },
    { db: 'work', uuid: 'u3', has: ['totp'] },
  ])));
  assert.deepEqual(popup.logins(), [
    ['alice', 'personal', 'username'],
    ['Titled', 'personal', 'password'],
    ['work', 'code'],
  ]);
});

test('what kpa sends is shown as text, never as markup', async () => {
  const hostile = '<img src=x onerror=alert(1)>';
  // The fake DOM throws on any use of innerHTML, so this would fail there.
  const popup = await loadPopup(answering(loginsAnswer(
    [{ db: hostile, uuid: 'u1', title: hostile, username: hostile, has: ['password'] }],
    [hostile],
  )));
  assert.deepEqual(popup.logins(), [[hostile, hostile, hostile, 'password']]);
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
  assert.deepEqual(popup.logins(), [['Example', 'bob', 'work', 'password']]);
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

test('a colour key names each outline\'s kind', async () => {
  const popup = await loadPopup(answering(loginsAnswer(
    [{ db: 'personal', uuid: 'u1', title: 'Example', has: ['password'] }],
    [],
    pageWith('username', 'password'),
  )));
  assert.deepEqual(popup.key(), [['username', COLORS.username], ['password', COLORS.password]]);
});

test('a login says which of the fields found it fills', async () => {
  const popup = await loadPopup(answering(loginsAnswer(
    [
      { db: 'personal', uuid: 'u1', title: 'Both', has: ['username', 'password'] },
      { db: 'personal', uuid: 'u2', title: 'Seed only', has: ['totp'] },
      { db: 'personal', uuid: 'u3', title: 'Everything', has: ['username', 'password', 'totp'] },
    ],
    [],
    pageWith('password', 'totp'),
  )));
  assert.deepEqual(popup.logins().map((line) => line.at(-1)), ['password', 'code', 'password, code']);
  assert.equal(popup.status(), '');
  assert.deepEqual(popup.pickable(), [true, true, true]);
});

test('a login with nothing to fill here can\'t be picked', async () => {
  const popup = await loadPopup(answering(loginsAnswer(
    [
      { db: 'personal', uuid: 'u1', title: 'Fills', has: ['username', 'password'] },
      { db: 'personal', uuid: 'u2', title: 'Seed only', has: ['totp'] },
    ],
    [],
    pageWith('username'),
  )));
  assert.deepEqual(popup.logins().map((line) => line.at(-1)), ['username', 'nothing to fill']);
  assert.deepEqual(popup.pickable(), [true, false]);
});

test('a sign-up page: nothing outlined, and the popup says so', async () => {
  const popup = await loadPopup(answering(loginsAnswer(
    [{ db: 'personal', uuid: 'u1', title: 'Example', has: ['username', 'password'] }],
    [],
    { signup: true, fields: [] },
  )));
  assert.match(popup.status(), /looks like a sign-up form: kpa fills nothing here/);
  assert.deepEqual(popup.key(), []);
  assert.deepEqual(popup.pickable(), [false]);
});

test('a page with no field it can see says so, and to scroll', async () => {
  const popup = await loadPopup(answering(loginsAnswer(
    [{ db: 'personal', uuid: 'u1', title: 'Example', has: ['password'] }],
    [],
    { signup: false, fields: [] },
  )));
  assert.match(popup.status(), /^kpa found no field it can see on this page\. .*scroll to it/);
  assert.deepEqual(popup.pickable(), [false]);
});

test('a page the script couldn\'t read says so, and its logins can\'t be picked', async () => {
  const popup = await loadPopup(answering(loginsAnswer(
    [{ db: 'personal', uuid: 'u1', title: 'Example', has: ['password'] }],
    [],
    null,
  )));
  assert.equal(popup.status(), "kpa couldn't read this page's fields.");
  assert.deepEqual(popup.key(), []);
  assert.deepEqual(popup.pickable(), [false]);
});

test('the colour key is cleared when the answer is an error', async () => {
  let failing = false;
  const popup = await loadPopup({
    ask: (message) => {
      if (message.type === 'unlock') {
        failing = true;
        return { v: 1, ok: true };
      }
      return failing ? { v: 1, ok: false, error: 'no_display' } : loginsAnswer(
        [{ db: 'work', uuid: 'u1', title: 'Example', has: ['password'] }],
        ['work'],
      );
    },
  });
  assert.equal(popup.key().length, 3);
  popup.unlockButton(0).click();
  await settle();
  assert.deepEqual(popup.key(), []);
});

const TWO = [
  { db: 'personal', uuid: 'u1', title: 'First', username: 'alice', has: ['username', 'password'] },
  { db: 'work', uuid: 'u2', title: 'Second', username: 'bob', has: ['password', 'totp'] },
];
const SEED_ONLY = { db: 'personal', uuid: 'u0', title: 'Seed only', has: ['totp'] };
const WRITTEN = { v: 1, ok: true, written: ['username', 'password'], left: [] };

// A popup listing `logins` on a page with `kinds` of field, whose picks are
// answered by `fill`.
function pickingPopup(logins, kinds, fill) {
  return loadPopup({
    ask: (message) => (message.type === 'fill' ? fill(message) : loginsAnswer(logins, [], pageWith(...kinds))),
  });
}

test('the logins are numbered', async () => {
  const popup = await pickingPopup(TWO, ['username', 'password'], () => WRITTEN);
  assert.deepEqual(popup.numbers(), ['1', '2']);
});

test('the first login a pick can fill is selected', async () => {
  const popup = await pickingPopup([SEED_ONLY, ...TWO], ['username', 'password'], () => WRITTEN);
  assert.deepEqual(popup.selected(), [false, true, false]);
});

test('Enter picks the selected login: kpa is asked for the fields it fills, and the popup closes', async () => {
  const popup = await pickingPopup(TWO, ['username', 'password'], () => WRITTEN);
  popup.press('Enter');
  await settle();
  assert.deepEqual(popup.sent.at(-1), {
    type: 'fill',
    tabId: 7,
    origin: 'https://example.com',
    db: 'personal',
    uuid: 'u1',
    fields: ['username', 'password'],
  });
  assert.equal(popup.closed(), true);
});

test('a pick asks only for the kinds the page has fields for and the login has', async () => {
  const popup = await pickingPopup(TWO, ['password', 'totp'], () => ({ ...WRITTEN, written: ['password'] }));
  popup.press('2');
  await settle();
  assert.deepEqual(popup.sent.at(-1).fields, ['password', 'totp']);
  assert.equal(popup.sent.at(-1).uuid, 'u2');
});

test('the arrow keys move the selection among the logins a pick can fill', async () => {
  const popup = await pickingPopup([SEED_ONLY, ...TWO], ['username', 'password'], () => WRITTEN);
  assert.equal(popup.press('ArrowDown').prevented, true);
  assert.deepEqual(popup.selected(), [false, false, true]);
  popup.press('ArrowDown');
  assert.deepEqual(popup.selected(), [false, false, true], 'stops at the last');
  popup.press('ArrowUp');
  assert.deepEqual(popup.selected(), [false, true, false]);
  popup.press('ArrowUp');
  assert.deepEqual(popup.selected(), [false, true, false], 'stops at the first it can fill');
  popup.press('ArrowDown');
  popup.press('Enter');
  await settle();
  assert.equal(popup.sent.at(-1).uuid, 'u2');
});

test('1 to 9 pick the login of that number', async () => {
  const popup = await pickingPopup(TWO, ['username', 'password'], () => WRITTEN);
  popup.press('2');
  await settle();
  assert.equal(popup.sent.at(-1).uuid, 'u2');
  assert.equal(popup.closed(), true);
});

test('a number with no login, or a login that can\'t be filled, picks nothing', async () => {
  const popup = await pickingPopup([SEED_ONLY, ...TWO], ['username', 'password'], () => WRITTEN);
  for (const key of ['1', '9', '0', 'a']) {
    popup.press(key);
  }
  await settle();
  assert.deepEqual(popup.sent.map((message) => message.type), ['logins']);
  assert.equal(popup.closed(), false);
});

test('a click picks a login', async () => {
  const popup = await pickingPopup(TWO, ['username', 'password'], () => WRITTEN);
  popup.line(1).click();
  await settle();
  assert.equal(popup.sent.at(-1).uuid, 'u2');
});

test('Enter on an Unlock button is the button\'s, not a pick', async () => {
  const popup = await loadPopup({ ask: () => loginsAnswer(TWO, ['archive'], pageWith('username', 'password')) });
  popup.press('Enter', popup.unlockButton(0));
  await settle();
  assert.deepEqual(popup.sent.map((message) => message.type), ['logins']);
});

test('a second pick while one waits for its answer is ignored', async () => {
  let answer;
  const popup = await pickingPopup(TWO, ['username', 'password'], () => new Promise((resolve) => { answer = resolve; }));
  popup.press('1');
  popup.press('2');
  popup.press('Enter');
  await settle();
  assert.equal(popup.sent.filter((message) => message.type === 'fill').length, 1);
  answer(WRITTEN);
  await settle();
  assert.equal(popup.closed(), true);
});

for (const [reason, text] of [
  ['gone', 'no longer in the page'],
  ['too_short', 'too short for the value'],
  ['code_length', 'no field for each digit'],
]) {
  test(`a field left alone as ${reason} keeps the popup open and says why`, async () => {
    const left = { v: 1, ok: true, written: [], left: [{ kind: 'totp', reason }] };
    const popup = await pickingPopup(TWO, ['totp'], () => left);
    popup.press('2');
    await settle();
    assert.equal(popup.status(), `Not filled: code field (${text}).`);
    assert.equal(popup.closed(), false);
  });
}

test('several fields left alone are all named', async () => {
  const left = {
    v: 1,
    ok: true,
    written: [],
    left: [{ kind: 'username', reason: 'gone' }, { kind: 'password', reason: 'too_short' }],
  };
  const popup = await pickingPopup(TWO, ['username', 'password'], () => left);
  popup.press('Enter');
  await settle();
  assert.equal(
    popup.status(),
    'Not filled: username field (no longer in the page); password field (too short for the value).',
  );
});

test('a page that moved on since the logins were listed: the popup lists again', async () => {
  let listed = 0;
  const popup = await loadPopup({
    ask: (message) => {
      if (message.type === 'fill') {
        return { v: 1, ok: false, error: 'origin_changed' };
      }
      listed += 1;
      return loginsAnswer(listed === 1 ? TWO : [TWO[1]], [], pageWith('username', 'password'));
    },
  });
  popup.press('Enter');
  await settle();
  assert.deepEqual(popup.sent.map((message) => message.type), ['logins', 'fill', 'logins']);
  assert.equal(popup.logins().length, 1);
  assert.equal(popup.closed(), false);
});

for (const [error, text] of [
  ['not_found', /no longer offers that login/],
  ['locked', /locked: unlock it/],
  ['stale', /changed on disk and is locked/],
]) {
  test(`${error} on a pick lists again, with the reason`, async () => {
    const popup = await pickingPopup(TWO, ['username', 'password'], () => ({ v: 1, ok: false, error }));
    popup.press('Enter');
    await settle();
    assert.deepEqual(popup.sent.map((message) => message.type), ['logins', 'fill', 'logins']);
    assert.match(popup.status(), text);
    assert.equal(popup.closed(), false);
  });
}

for (const [answer, text] of [
  [{ v: 1, ok: false, error: 'field_empty' }, /no value for a field/],
  [{ v: 1, ok: false, error: 'no_display' }, /can't fill here/],
  [{ v: 1, ok: false, error: 'daemon_unreachable' }, /not reachable/],
  [{ v: 1, ok: false, error: 'fill_failed', detail: 'Cannot access contents of the page.' }, /couldn't write into this page.*Cannot access/],
  [{ v: 2, ok: false, error: 'version_mismatch', extension_v: 1 }, /update the extension/],
]) {
  test(`${answer.error} on a pick says so and keeps the popup open`, async () => {
    const popup = await pickingPopup(TWO, ['username', 'password'], () => answer);
    popup.press('Enter');
    await settle();
    assert.match(popup.status(), text);
    assert.equal(popup.closed(), false);
    assert.equal(popup.logins().length, 2);
  });
}

test('a pick that throws is shown, and the next one still works', async () => {
  let first = true;
  const popup = await pickingPopup(TWO, ['username', 'password'], () => {
    if (first) {
      first = false;
      throw new Error('Could not establish connection.');
    }
    return WRITTEN;
  });
  popup.press('Enter');
  await settle();
  assert.equal(popup.status(), 'Something went wrong: Could not establish connection.');
  popup.press('Enter');
  await settle();
  assert.equal(popup.closed(), true);
});

test('a pick says which document the logins were listed for', async () => {
  const popup = await loadPopup({
    ask: (message) => (message.type === 'fill'
      ? WRITTEN
      : { ...loginsAnswer(TWO, [], pageWith('username', 'password')), documentId: 'A1B2C3' }),
  });
  popup.press('Enter');
  await settle();
  assert.equal(popup.sent.at(-1).documentId, 'A1B2C3');
});
