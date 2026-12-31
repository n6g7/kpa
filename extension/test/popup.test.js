const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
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

test('one line per match: title, username, database and what a pick fills', async () => {
  const popup = await loadPopup(answering(loginsAnswer([
    { db: 'personal', uuid: 'u1', title: 'Example', username: 'alice', has: ['username', 'password'] },
    { db: 'work', uuid: 'u2', title: 'Example SSO', username: 'bob', has: ['password'] },
  ])));
  assert.deepEqual(popup.logins(), [
    ['Example', 'alice', 'personal', 'fills username, password'],
    ['Example SSO', 'bob', 'work', 'fills password'],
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
    ['alice', 'personal', 'fills username'],
    ['Titled', 'personal', 'fills password'],
    ['work', 'fills code'],
  ]);
});

test('what kpa sends is shown as text, never as markup', async () => {
  const hostile = '<img src=x onerror=alert(1)>';
  // The fake DOM throws on any use of innerHTML, so this would fail there.
  const popup = await loadPopup(answering(loginsAnswer(
    [{ db: hostile, uuid: 'u1', title: hostile, username: hostile, has: ['password'] }],
    [`${hostile}2`],
  )));
  assert.deepEqual(popup.logins(), [[hostile, hostile, hostile, 'fills password']]);
  assert.deepEqual(popup.locked(), [`Unlock ${hostile}2`]);
});

test('an Unlock line per locked database, under the matches', async () => {
  const popup = await loadPopup(answering(loginsAnswer(
    [{ db: 'personal', uuid: 'u1', title: 'Example', username: 'alice', has: ['password'] }],
    ['work', 'archive'],
  )));
  assert.equal(popup.logins().length, 1);
  assert.deepEqual(popup.locked(), ['Unlock work', 'Unlock archive']);
  assert.equal(popup.status(), '');
  assert.deepEqual(popup.numbers(), ['1', '2', '3']);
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
  const popup = await loadPopup(answering({ v: 4, ok: false, error: 'version_mismatch', extension_v: 3 }));
  assert.match(popup.status(), /version 4.*this extension version 3: update the extension\.$/);
});

test('a kpa on an older protocol: update kpa', async () => {
  const popup = await loadPopup(answering({ v: 2, ok: false, error: 'version_mismatch', extension_v: 3 }));
  assert.match(popup.status(), /version 2.*this extension version 3: update kpa\.$/);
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
  popup.line(0).click();
  await settle();
  assert.deepEqual(popup.sent, [
    { type: 'logins', tabId: 7 },
    { type: 'unlock', tabId: 7, db: 'work' },
    { type: 'logins', tabId: 7 },
  ]);
  assert.deepEqual(popup.logins(), [['Example', 'bob', 'fills password']]);
  assert.deepEqual(popup.locked(), []);
});

test('while kpa asks for the password, the popup says so', async () => {
  const popup = await loadPopup({
    ask: (message) => (message.type === 'unlock' ? new Promise(() => {}) : loginsAnswer([], ['work'])),
  });
  popup.line(0).click();
  await settle();
  assert.equal(popup.status(), 'Waiting for the password prompt for work.');
  assert.equal(popup.statusTone(), 'busy');
});

const unlockFailures = [
  [{ v: 1, ok: false, error: 'prompt_cancelled' }, 'The password prompt for work was dismissed.'],
  [{ v: 1, ok: false, error: 'wrong_credentials' }, 'work did not open with what was entered.'],
  [
    { v: 1, ok: false, error: 'unlock_failed', db: 'work', detail: 'the database file could not be read' },
    'work could not be unlocked: the database file could not be read',
  ],
  [{ v: 1, ok: false, error: 'unlock_failed', db: 'work' }, 'work could not be unlocked.'],
  [{ v: 1, ok: false, error: 'unlock_in_progress' }, 'The password prompt for work is already open.'],
  [{ v: 1, ok: false, error: 'no_display' }, /can't fill here/],
  [{ v: 1, ok: false, error: 'daemon_unreachable' }, /not reachable/],
];

for (const [answer, text] of unlockFailures) {
  test(`an unlock that ends in ${answer.error} says so and keeps the Unlock line`, async () => {
    const popup = await loadPopup({
      ask: (message) => (message.type === 'unlock' ? answer : loginsAnswer([], ['work'])),
    });
    popup.line(0).click();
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
  assert.deepEqual(
    popup.logins().map((line) => line.at(-1)),
    ['fills password', 'fills code', 'fills password, code'],
  );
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
  assert.deepEqual(popup.logins().map((line) => line.at(-1)), ['fills username', 'fills nothing here']);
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
  popup.line(1).click();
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
  [{ v: 4, ok: false, error: 'version_mismatch', extension_v: 3 }, /update the extension/],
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

test('an answer that went well and names no fields left alone is no success', async () => {
  for (const answer of [{ v: 3, ok: true }, { v: 3, ok: true, written: ['password'] }, { v: 3, ok: true, left: 'password' }]) {
    const popup = await pickingPopup(TWO, ['username', 'password'], () => answer);
    popup.press('Enter');
    await settle();
    assert.match(popup.status(), /couldn't write into this page/, JSON.stringify(answer));
    assert.equal(popup.closed(), false);
  }
});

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

// The look: what a line shows, and when.

test('a login\'s fields are three squares in fixed slots, filled in the colours of the outlines', async () => {
  const popup = await loadPopup(answering(loginsAnswer(
    [
      { db: 'personal', uuid: 'u1', title: 'All', has: ['username', 'password', 'totp'] },
      { db: 'personal', uuid: 'u2', title: 'Password', has: ['password'] },
      { db: 'personal', uuid: 'u3', title: 'Code and user', has: ['username', 'totp'] },
    ],
    [],
    pageWith('username', 'password', 'totp'),
  )));
  const { username, password, totp } = COLORS;
  assert.deepEqual(popup.squares(0), [username, password, totp]);
  assert.deepEqual(popup.squares(1), [null, password, null]);
  assert.deepEqual(popup.squares(2), [username, null, totp]);
});

test('a square is filled only for a kind the page has a field for and the login has', async () => {
  const popup = await loadPopup(answering(loginsAnswer(
    [{ db: 'personal', uuid: 'u1', title: 'All', has: ['username', 'password', 'totp'] }],
    [],
    pageWith('password'),
  )));
  assert.deepEqual(popup.squares(0), [null, COLORS.password, null]);
});

test('the squares are named in words, for a title and for a screen reader', async () => {
  const popup = await loadPopup(answering(loginsAnswer(
    [
      { db: 'personal', uuid: 'u1', title: 'Both', has: ['username', 'password'] },
      { db: 'personal', uuid: 'u2', title: 'Seed only', has: ['totp'] },
    ],
    [],
    pageWith('username', 'password'),
  )));
  assert.equal(popup.squareName(0), 'fills username, password');
  assert.equal(popup.squareName(1), 'fills nothing here');
  assert.deepEqual(popup.logins().map((line) => line.at(-1)), ['fills username, password', 'fills nothing here']);
  assert.deepEqual(popup.squares(1), [null, null, null]);
});

test('a database\'s name is shown when the lines come from more than one', async () => {
  const popup = await loadPopup(answering(loginsAnswer([
    { db: 'personal', uuid: 'u1', title: 'One', has: ['password'] },
    { db: 'work', uuid: 'u2', title: 'Two', has: ['password'] },
  ])));
  assert.deepEqual(popup.logins().map((line) => line.at(-2)), ['personal', 'work']);
});

test('a database\'s name is left out when every login is from the same one', async () => {
  const popup = await loadPopup(answering(loginsAnswer([
    { db: 'personal', uuid: 'u1', title: 'One', username: 'alice', has: ['password'] },
    { db: 'personal', uuid: 'u2', title: 'Two', has: ['password'] },
  ])));
  assert.deepEqual(popup.logins(), [['One', 'alice', 'fills password'], ['Two', 'fills password']]);
});

test('a locked database counts: logins from one database beside an Unlock line of another show theirs', async () => {
  const popup = await loadPopup(answering(loginsAnswer(
    [{ db: 'personal', uuid: 'u1', title: 'One', has: ['password'] }],
    ['archive'],
  )));
  assert.deepEqual(popup.logins(), [['One', 'personal', 'fills password']]);
});

test('the page\'s host is shown, and plain http is marked', async () => {
  const secure = await loadPopup(answering(loginsAnswer([])));
  assert.equal(secure.origin(), 'example.com');
  assert.equal(secure.originScheme(), 'https');
  const plain = await loadPopup(answering({ ...loginsAnswer([]), origin: 'http://router.lan:8080' }));
  assert.equal(plain.origin(), 'router.lan:8080');
  assert.equal(plain.originScheme(), 'http');
});

test('no host is shown when kpa can\'t answer', async () => {
  const popup = await loadPopup(answering({ v: 1, ok: false, error: 'no_display' }));
  assert.equal(popup.origin(), '');
});

test('the status line has a tone: info, warn, error or busy', async () => {
  const none = await loadPopup(answering(loginsAnswer([])));
  assert.equal(none.statusTone(), 'info');
  const signup = await loadPopup(answering(loginsAnswer(
    [{ db: 'personal', uuid: 'u1', title: 'Example', has: ['password'] }],
    [],
    { signup: true, fields: [] },
  )));
  assert.equal(signup.statusTone(), 'warn');
  const nofields = await loadPopup(answering(loginsAnswer(
    [{ db: 'personal', uuid: 'u1', title: 'Example', has: ['password'] }],
    [],
    { signup: false, fields: [] },
  )));
  assert.equal(nofields.statusTone(), 'info');
  const failed = await loadPopup(answering({ v: 1, ok: false, error: 'no_display' }));
  assert.equal(failed.statusTone(), 'error');
  const clear = await loadPopup(answering(loginsAnswer(
    [{ db: 'personal', uuid: 'u1', title: 'Example', has: ['password'] }],
  )));
  assert.equal(clear.statusTone(), '');
});

// The Unlock lines: numbered on from the logins, and reached by the keys.

const ONE = { db: 'personal', uuid: 'u1', title: 'One', username: 'alice', has: ['username', 'password'] };

// A popup listing `logins` and `locked` databases, whose unlocks and fills are
// answered by `answer`.
function unlockingPopup(logins, locked, answer = () => ({ v: 1, ok: true })) {
  return loadPopup({
    ask: (message) => (message.type === 'logins'
      ? loginsAnswer(logins, locked, pageWith('username', 'password'))
      : answer(message)),
  });
}

test('the Unlock lines are numbered on from the logins', async () => {
  const popup = await unlockingPopup([ONE, { ...ONE, uuid: 'u2', title: 'Two' }], ['work', 'archive']);
  assert.deepEqual(popup.numbers(), ['1', '2', '3', '4']);
  assert.deepEqual(popup.locked(), ['Unlock work', 'Unlock archive']);
});

test('only nine lines have a number', async () => {
  const many = Array.from({ length: 10 }, (_, i) => ({ ...ONE, uuid: `u${i}`, title: `Login ${i}` }));
  const popup = await unlockingPopup(many, ['work']);
  assert.deepEqual(popup.numbers(), ['1', '2', '3', '4', '5', '6', '7', '8', '9', '', '']);
});

test('the number of an Unlock line picks it: kpa is asked to unlock that database', async () => {
  const popup = await unlockingPopup([ONE], ['work', 'archive']);
  popup.press('3');
  await settle();
  assert.deepEqual(popup.sent.slice(1), [{ type: 'unlock', tabId: 7, db: 'archive' }, { type: 'logins', tabId: 7 }]);
});

test('the arrow keys go from the last login to the Unlock lines and back', async () => {
  const popup = await unlockingPopup([ONE], ['work', 'archive']);
  assert.deepEqual(popup.selected(), [true, false, false]);
  popup.press('ArrowDown');
  assert.deepEqual(popup.selected(), [false, true, false]);
  popup.press('ArrowDown');
  assert.deepEqual(popup.selected(), [false, false, true]);
  popup.press('ArrowDown');
  assert.deepEqual(popup.selected(), [false, false, true], 'stops at the last');
  popup.press('ArrowUp');
  popup.press('ArrowUp');
  assert.deepEqual(popup.selected(), [true, false, false]);
});

test('Enter on a selected Unlock line unlocks its database', async () => {
  const popup = await unlockingPopup([ONE], ['work']);
  popup.press('ArrowDown');
  popup.press('Enter');
  await settle();
  assert.deepEqual(popup.sent.slice(1), [{ type: 'unlock', tabId: 7, db: 'work' }, { type: 'logins', tabId: 7 }]);
});

test('with no login a pick can fill, the first Unlock line is selected', async () => {
  const popup = await unlockingPopup([], ['work', 'archive']);
  assert.deepEqual(popup.selected(), [true, false]);
  popup.press('Enter');
  await settle();
  assert.deepEqual(popup.sent[1], { type: 'unlock', tabId: 7, db: 'work' });
});

test('a login that can\'t be filled is skipped by the arrows, an Unlock line is not', async () => {
  const seedOnly = { db: 'personal', uuid: 'u0', title: 'Seed only', has: ['totp'] };
  const popup = await unlockingPopup([seedOnly], ['work']);
  assert.deepEqual(popup.selected(), [false, true]);
  assert.deepEqual(popup.pickable(), [false, true]);
});

test('a second unlock while one waits for its prompt is ignored', async () => {
  const popup = await unlockingPopup([], ['work', 'archive'], () => new Promise(() => {}));
  popup.press('Enter');
  popup.press('2');
  popup.line(1).click();
  await settle();
  assert.equal(popup.sent.filter((message) => message.type === 'unlock').length, 1);
});

test('a click on an Unlock line unlocks its database', async () => {
  const popup = await unlockingPopup([ONE], ['work']);
  popup.line(1).click();
  await settle();
  assert.deepEqual(popup.sent[1], { type: 'unlock', tabId: 7, db: 'work' });
});

test('Esc closes the popup', async () => {
  const popup = await unlockingPopup([ONE], ['work']);
  popup.press('Escape');
  assert.equal(popup.closed(), true);
});

test('Esc closes the popup with nothing listed, too', async () => {
  const popup = await loadPopup(answering({ v: 1, ok: false, error: 'no_display' }));
  popup.press('Escape');
  assert.equal(popup.closed(), true);
});

// Search: what is typed is looked for in every entry.

const RESULTS = [
  { db: 'personal', uuid: 's1', title: 'Hub', username: 'alice', has: ['username', 'password', 'totp'], host: 'hub.example', matches_origin: true },
  { db: 'personal', uuid: 's2', title: 'Lab', username: 'alice', has: ['username', 'password'], host: 'lab.example', matches_origin: false },
  { db: 'archive', uuid: 's3', title: 'Old notes', has: ['password'], matches_origin: false },
];
const FOUND_BY_SEARCH = pageWith('username', 'password');

// A popup whose page kpa has `logins` for (and `page`, as the find script saw
// it), whose searches are answered by `searching` and picks by `fill`.
function searchingPopup({ logins = [ONE], page = pageWith('username', 'password', 'totp'), searching, fill = () => WRITTEN }) {
  return loadPopup({
    ask: (message) => {
      if (message.type === 'logins') {
        return loginsAnswer(logins, [], page);
      }
      return message.type === 'search' ? searching(message) : fill(message);
    },
  });
}

const found = (results = RESULTS, extra = {}) => ({ v: 3, ok: true, results, ...extra });

// What kpa lists for a page it has no login for: nothing, and so no look at the
// page, which the find script makes only for a site with a login.
const LISTING_WITHOUT_PAGE = { v: 3, ok: true, logins: [], locked: [], origin: 'https://example.com' };

test('the search field is there once kpa has answered, and not when it can\'t', async () => {
  const popup = await searchingPopup({ searching: () => found() });
  assert.equal(popup.searchShown(), true);
  const failed = await loadPopup(answering({ v: 3, ok: false, error: 'no_display' }));
  assert.equal(failed.searchShown(), false);
});

test('/ goes to the search field, and the key is not typed into it', async () => {
  const popup = await searchingPopup({ searching: () => found() });
  assert.equal(popup.searchFocused(), false);
  assert.equal(popup.press('/').prevented, true);
  assert.equal(popup.searchFocused(), true);
  // In the field, / is a character like another.
  assert.equal(popup.press('/').prevented, false);
});

test('/ does nothing where there is no search field', async () => {
  const popup = await loadPopup(answering({ v: 3, ok: false, error: 'no_display' }));
  assert.equal(popup.press('/').prevented, false);
  assert.equal(popup.searchFocused(), false);
});

test('what is typed goes to kpa, and the results take the place of the logins', async () => {
  const popup = await searchingPopup({ searching: () => found() });
  popup.type('hub');
  await settle();
  assert.deepEqual(popup.sent.at(-1), { type: 'search', tabId: 7, query: 'hub', lookAtPage: false });
  assert.deepEqual(popup.logins().map((line) => line[0]), ['Hub', 'Lab', 'Old notes']);
  assert.equal(popup.status(), '3 entries match “hub”.');
  assert.deepEqual(popup.locked(), []);
});

test('the query is trimmed, and what is left is looked for as it is', async () => {
  const popup = await searchingPopup({ searching: () => found() });
  popup.type('  two words ');
  await settle();
  assert.equal(popup.sent.at(-1).query, 'two words');
});

test('a result shows its host, or that it has no URL, and a result for another site says so', async () => {
  const popup = await searchingPopup({ searching: () => found() });
  popup.type('a');
  await settle();
  assert.deepEqual(popup.url(0), { text: 'hub.example', other: false, title: '', name: undefined });
  const other = popup.url(1);
  assert.equal(other.other, true);
  assert.match(other.text, /^⚠︎ lab\.example$/);
  assert.equal(other.title, 'not this site');
  assert.equal(other.name, 'not this site: lab.example');
  const none = popup.url(2);
  assert.equal(none.other, true);
  assert.match(none.text, /^⚠︎ no URL$/);
  assert.equal(none.name, 'not this site: no URL');
});

test('a result\'s squares are for the page\'s fields, as a login\'s are', async () => {
  const popup = await searchingPopup({ searching: () => found(), page: pageWith('username', 'password') });
  popup.type('a');
  await settle();
  const { username, password } = COLORS;
  assert.deepEqual(popup.squares(0), [username, password, null]);
  assert.deepEqual(popup.squares(2), [null, password, null]);
});

test('a database\'s name is shown on the results when they come from more than one', async () => {
  const popup = await searchingPopup({ searching: () => found() });
  popup.type('a');
  await settle();
  assert.deepEqual(popup.logins().map((line) => line.at(-2)), ['personal', 'personal', 'archive']);
  const same = await searchingPopup({ searching: () => found(RESULTS.slice(0, 2)) });
  same.type('a');
  await settle();
  assert.deepEqual(same.logins().map((line) => line.length), [4, 4]);
  assert.equal(same.logins()[0].includes('personal'), false);
});

test('the number of a result picks it, and the first one a pick can fill is selected', async () => {
  const popup = await searchingPopup({ searching: () => found() });
  popup.type('a');
  await settle();
  assert.deepEqual(popup.selected(), [true, false, false]);
  assert.deepEqual(popup.numbers(), ['1', '2', '3']);
});

test('no entry matches', async () => {
  const popup = await searchingPopup({ searching: () => found([]) });
  popup.type('zzzq');
  await settle();
  assert.equal(popup.status(), 'No entry matches “zzzq”.');
  assert.deepEqual(popup.logins(), []);
});

test('the cap: kpa answers with twenty, and the status says to narrow the query', async () => {
  const many = Array.from({ length: 20 }, (_, i) => ({ ...RESULTS[0], uuid: `m${i}`, title: `Entry ${i}` }));
  const popup = await searchingPopup({ searching: () => found(many) });
  popup.type('entry');
  await settle();
  assert.equal(popup.logins().length, 20);
  assert.match(popup.status(), /^The first 20 entries matching “entry”: type more to narrow them\.$/);
});

test('one result is counted in the singular', async () => {
  const popup = await searchingPopup({ searching: () => found(RESULTS.slice(0, 1)) });
  popup.type('hub');
  await settle();
  assert.equal(popup.status(), '1 entry matches “hub”.');
});

test('an error from kpa is shown, and the search field stays', async () => {
  const popup = await searchingPopup({ searching: () => ({ v: 3, ok: false, error: 'no_display' }) });
  popup.type('hub');
  await settle();
  assert.match(popup.status(), /can't fill here/);
  assert.equal(popup.statusTone(), 'error');
  assert.equal(popup.searchShown(), true);
});

test('an empty field goes back to the page\'s logins, and asks kpa nothing', async () => {
  const popup = await searchingPopup({ searching: () => found() });
  popup.type('hub');
  await settle();
  const asked = popup.sent.length;
  popup.type('   ');
  await settle();
  assert.equal(popup.sent.length, asked);
  assert.deepEqual(popup.logins(), [['One', 'alice', 'fills username, password']]);
});

test('a late answer to an earlier query is dropped', async () => {
  const answers = [];
  const popup = await searchingPopup({ searching: () => new Promise((resolve) => { answers.push(resolve); }) });
  popup.type('h');
  popup.type('hu');
  await settle();
  // The second is answered first, then the first.
  answers[1](found(RESULTS.slice(0, 1)));
  await settle();
  answers[0](found(RESULTS));
  await settle();
  assert.equal(popup.logins().length, 1);
  assert.equal(popup.status(), '1 entry matches “hu”.');
});

test('a query cleared while its answer is on the way is not answered with results', async () => {
  let answer;
  const popup = await searchingPopup({ searching: () => new Promise((resolve) => { answer = resolve; }) });
  popup.type('hub');
  await settle();
  popup.type('');
  answer(found());
  await settle();
  assert.deepEqual(popup.logins(), [['One', 'alice', 'fills username, password']]);
});

// Which page the results are for.

test('a page kpa listed a login for has been looked at, and the search doesn\'t ask again', async () => {
  const popup = await searchingPopup({ searching: () => found() });
  popup.type('hub');
  await settle();
  assert.equal(popup.sent.at(-1).lookAtPage, false);
});

test('a page kpa had no login for is looked at with the first search, and not again', async () => {
  let page;
  const popup = await loadPopup({
    ask: (message) => {
      if (message.type === 'logins') {
        return LISTING_WITHOUT_PAGE;
      }
      page = message.lookAtPage ? { page: FOUND_BY_SEARCH, documentId: 'D1' } : {};
      return found(RESULTS, page);
    },
  });
  popup.type('hub');
  await settle();
  assert.equal(popup.sent.at(-1).lookAtPage, true);
  assert.deepEqual(popup.key().map(([name]) => name), ['username', 'password']);
  assert.deepEqual(popup.squares(0), [COLORS.username, COLORS.password, null]);
  popup.type('hubs');
  await settle();
  assert.equal(popup.sent.at(-1).lookAtPage, false);
  assert.deepEqual(popup.squares(0), [COLORS.username, COLORS.password, null]);
});

test('a page looked at for a search is the one a pick of a result is for', async () => {
  const popup = await loadPopup({
    ask: (message) => {
      if (message.type === 'logins') {
        return LISTING_WITHOUT_PAGE;
      }
      return message.type === 'search' ? found(RESULTS, { page: FOUND_BY_SEARCH, documentId: 'D1' }) : WRITTEN;
    },
  });
  popup.type('hub');
  await settle();
  popup.press('Enter');
  await settle();
  assert.equal(popup.sent.at(-1).documentId, 'D1');
});

test('what a search saw of the page is kept when the field is cleared, and for the next search', async () => {
  let asked = [];
  const popup = await loadPopup({
    ask: (message) => {
      asked.push(message);
      if (message.type === 'logins') {
        return LISTING_WITHOUT_PAGE;
      }
      return found(RESULTS, message.lookAtPage ? { page: FOUND_BY_SEARCH, documentId: 'D1' } : {});
    },
  });
  popup.type('hub');
  await settle();
  popup.type('');
  popup.type('lab');
  await settle();
  assert.deepEqual(asked.filter((m) => m.type === 'search').map((m) => m.lookAtPage), [true, false]);
});

test('results on a page with nothing to fill say so, and can\'t be picked', async () => {
  const popup = await searchingPopup({ searching: () => found(), page: { signup: true, fields: [] } });
  popup.type('hub');
  await settle();
  assert.match(popup.status(), /looks like a sign-up form/);
  assert.deepEqual(popup.pickable(), [false, false, false]);
});

// Picking a result.

test('Enter in the field picks the selected result, and kpa is told it comes from a search', async () => {
  const popup = await searchingPopup({ searching: () => found() });
  popup.press('/');
  popup.type('hub');
  await settle();
  popup.press('Enter');
  await settle();
  assert.deepEqual(popup.sent.at(-1), {
    type: 'fill',
    tabId: 7,
    origin: 'https://example.com',
    db: 'personal',
    uuid: 's1',
    fields: ['username', 'password', 'totp'],
    fromSearch: true,
  });
  assert.equal(popup.closed(), true);
});

test('a login of the page\'s own is not marked as from a search', async () => {
  const popup = await searchingPopup({ searching: () => found() });
  popup.press('Enter');
  await settle();
  assert.equal('fromSearch' in popup.sent.at(-1), false);
});

test('Enter in the field picks the selected result without leaving it', async () => {
  const popup = await searchingPopup({ searching: () => found() });
  popup.press('/');
  popup.type('a');
  await settle();
  popup.press('Enter');
  await settle();
  assert.equal(popup.sent.at(-1).uuid, 's1');
  assert.equal(popup.sent.at(-1).fromSearch, true);
});

test('digits are text in the field, and pick the line of that number once the list has the focus', async () => {
  const popup = await searchingPopup({ searching: () => found() });
  popup.press('/');
  popup.press('2');
  popup.press('1');
  popup.type('a');
  popup.press('3');
  await settle();
  assert.deepEqual(popup.sent.map((message) => message.type), ['logins', 'search']);
  popup.press('ArrowDown');
  assert.equal(popup.searchFocused(), false);
  popup.press('2');
  await settle();
  assert.equal(popup.sent.at(-1).uuid, 's2');
});

test('a result that\'s gone is searched for again, with the page looked at again', async () => {
  let first = true;
  const popup = await searchingPopup({
    searching: () => found(),
    fill: () => {
      if (first) {
        first = false;
        return { v: 3, ok: false, error: 'not_found' };
      }
      return WRITTEN;
    },
  });
  popup.press('/');
  popup.type('hub');
  await settle();
  popup.press('Enter');
  await settle();
  assert.deepEqual(popup.sent.map((message) => message.type), ['logins', 'search', 'fill', 'search']);
  assert.equal(popup.sent.at(-1).lookAtPage, true);
  assert.match(popup.status(), /no longer offers that login/);
  assert.equal(popup.logins().length, 3);
});

test('a page that moved on is searched again, not listed', async () => {
  let first = true;
  const popup = await searchingPopup({
    searching: () => found(),
    fill: () => {
      if (first) {
        first = false;
        return { v: 3, ok: false, error: 'origin_changed' };
      }
      return WRITTEN;
    },
  });
  popup.type('hub');
  await settle();
  popup.press('Enter');
  await settle();
  assert.deepEqual(popup.sent.map((message) => message.type), ['logins', 'search', 'fill', 'search']);
});

// Esc, and which of the list and the field has the focus.

// A popup with results shown, and the field focused with a query typed.
async function popupInTheField() {
  const popup = await searchingPopup({ searching: () => found() });
  popup.press('/');
  popup.type('hub');
  await settle();
  return popup;
}

test('Esc in the search field takes the focus back to the list, and the query and its results stay', async () => {
  const popup = await popupInTheField();
  const escape = popup.press('Escape');
  await settle();
  assert.equal(popup.searchFocused(), false);
  assert.equal(popup.searchValue(), 'hub');
  assert.equal(popup.closed(), false);
  assert.deepEqual(popup.logins().map((line) => line[0]), ['Hub', 'Lab', 'Old notes']);
  assert.equal(popup.status(), '3 entries match \u201chub\u201d.');
  // The browser is kept from closing the popup on it.
  assert.equal(escape.prevented, true);
  assert.equal(escape.stopped, true);
});

test('Esc on the list closes the popup, whatever the field holds', async () => {
  const popup = await popupInTheField();
  popup.press('Escape');
  assert.equal(popup.closed(), false);
  popup.press('Escape');
  assert.equal(popup.closed(), true);
});

test('Esc on the list closes the popup when nothing was searched for', async () => {
  const popup = await searchingPopup({ searching: () => found() });
  popup.press('Escape');
  assert.equal(popup.closed(), true);
});

test('Esc in the field with nothing typed leaves the field and keeps the popup', async () => {
  const popup = await searchingPopup({ searching: () => found() });
  popup.press('/');
  popup.press('Escape');
  await settle();
  assert.equal(popup.searchFocused(), false);
  assert.equal(popup.closed(), false);
  popup.press('Escape');
  assert.equal(popup.closed(), true);
});

test('the down arrow in the field goes to the results: the focus moves and the selection stays', async () => {
  const popup = await popupInTheField();
  const down = popup.press('ArrowDown');
  assert.equal(popup.searchFocused(), false);
  assert.deepEqual(popup.selected(), [true, false, false]);
  assert.equal(popup.searchValue(), 'hub');
  assert.equal(down.prevented, true);
  assert.equal(down.stopped, true);
  // From the list the arrows move the selection, and 1 to 9 pick.
  popup.press('ArrowDown');
  assert.deepEqual(popup.selected(), [false, true, false]);
});

test('Tab in the field goes to the results, and Shift+Tab is left to the browser', async () => {
  const popup = await popupInTheField();
  const shifted = popup.press('Tab', { shiftKey: true });
  assert.equal(popup.searchFocused(), true);
  assert.equal(shifted.prevented, false);
  const tab = popup.press('Tab');
  assert.equal(popup.searchFocused(), false);
  assert.equal(tab.prevented, true);
  assert.deepEqual(popup.selected(), [true, false, false]);
});

test('the up arrow on the first line goes back to the field, and on another it moves up', async () => {
  const popup = await popupInTheField();
  popup.press('ArrowDown');
  popup.press('ArrowDown');
  assert.deepEqual(popup.selected(), [false, true, false]);
  popup.press('ArrowUp');
  assert.equal(popup.searchFocused(), false);
  assert.deepEqual(popup.selected(), [true, false, false]);
  const up = popup.press('ArrowUp');
  assert.equal(popup.searchFocused(), true);
  assert.equal(up.prevented, true);
  assert.deepEqual(popup.selected(), [true, false, false], 'the selection stays');
  assert.equal(popup.searchValue(), 'hub');
});

test('/ goes back to the field from the list, with the query as it was', async () => {
  const popup = await popupInTheField();
  popup.press('Escape');
  assert.equal(popup.searchFocused(), false);
  popup.press('/');
  assert.equal(popup.searchFocused(), true);
  assert.equal(popup.searchValue(), 'hub');
});

test('the up arrow on the first line goes to the field even when no result can be picked', async () => {
  const popup = await searchingPopup({ searching: () => found([]) });
  popup.press('/');
  popup.type('zzz');
  await settle();
  popup.press('ArrowDown');
  popup.press('ArrowUp');
  assert.equal(popup.searchFocused(), true);
});

test('where there is no field the up arrow on the first line just stays', async () => {
  const popup = await loadPopup(answering({ v: 3, ok: false, error: 'no_display' }));
  const up = popup.press('ArrowUp');
  assert.equal(popup.searchFocused(), false);
  assert.equal(up.prevented, true);
});

test('Enter on the list picks the selected result, with the field left as it was', async () => {
  const popup = await popupInTheField();
  popup.press('ArrowDown');
  popup.press('ArrowDown');
  popup.press('Enter');
  await settle();
  assert.equal(popup.sent.at(-1).uuid, 's2');
  assert.equal(popup.searchValue(), 'hub');
});

test('the Unlock lines come back with the logins when the field is cleared', async () => {
  const popup = await loadPopup({
    ask: (message) => (message.type === 'logins'
      ? loginsAnswer([ONE], ['work'], pageWith('username', 'password'))
      : found()),
  });
  popup.type('hub');
  await settle();
  assert.deepEqual(popup.locked(), []);
  popup.type('');
  await settle();
  assert.deepEqual(popup.locked(), ['Unlock work']);
});

test('what kpa sends in a result is shown as text, never as markup', async () => {
  const hostile = '<img src=x onerror=alert(1)>';
  const popup = await searchingPopup({
    searching: () => found([{ db: hostile, uuid: 's1', title: hostile, username: hostile, host: hostile, has: ['password'], matches_origin: false }]),
  });
  popup.type('x');
  await settle();
  assert.equal(popup.logins()[0][0], hostile);
  assert.match(popup.url(0).text, new RegExp(hostile.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')));
});

test('the hint for Esc in the search field says it goes back to the list, except in Firefox', async () => {
  const chromium = await searchingPopup({ searching: () => found() });
  assert.equal(chromium.escapeHint(), 'list');
  const firefox = await loadPopup({ firefox: true, ask: () => loginsAnswer([ONE]) });
  assert.equal(firefox.escapeHint(), 'close');
});

// The page's logins, with the entry the background says was picked on the
// previous page.
const withPrevious = (logins, previous, kinds) => ({ ...loginsAnswer(logins, [], pageWith(...kinds)), previous });

test('the login picked on the previous page comes first, is selected, and says why', async () => {
  const popup = await loadPopup(answering(withPrevious(TWO, { db: 'work', uuid: 'u2' }, ['password'])));
  assert.deepEqual(popup.logins(), [
    ['Second', 'bob', 'last pick', 'work', 'fills password'],
    ['First', 'alice', 'personal', 'fills password'],
  ]);
  assert.deepEqual(popup.numbers(), ['1', '2']);
  assert.deepEqual(popup.selected(), [true, false]);
});

test('the note is short, and a hover and a screen reader get the whole of it', async () => {
  const popup = await loadPopup(answering(withPrevious(TWO, { db: 'work', uuid: 'u2' }, ['password'])));
  const note = popup.line(0).child('who').children.find((part) => part.hasClass('again'));
  assert.equal(note.textContent, 'last pick');
  assert.equal(note.title, 'picked on the previous page');
  assert.equal(note.attributes['aria-label'], 'picked on the previous page');
  assert.equal(note.attributes.role, 'note');
});

test('Enter picks it, with the kinds of field this page has', async () => {
  const popup = await loadPopup({
    ask: (message) => (message.type === 'fill' ? WRITTEN : withPrevious(TWO, { db: 'work', uuid: 'u2' }, ['password'])),
  });
  popup.press('Enter');
  await settle();
  assert.deepEqual(popup.sent.at(-1), {
    type: 'fill',
    tabId: 7,
    origin: 'https://example.com',
    db: 'work',
    uuid: 'u2',
    fields: ['password'],
  });
  assert.equal(popup.closed(), true);
});

test('the others keep the order kpa listed them in', async () => {
  const three = [...TWO, { db: 'personal', uuid: 'u3', title: 'Third', has: ['password'] }];
  const popup = await loadPopup(answering(withPrevious(three, { db: 'personal', uuid: 'u3' }, ['password'])));
  assert.deepEqual(popup.logins().map(([title]) => title), ['Third', 'First', 'Second']);
});

test('a login this page can fill nothing of is not moved, and says nothing', async () => {
  // Second has no username for a username page to take.
  const popup = await loadPopup(answering(withPrevious(TWO, { db: 'work', uuid: 'u2' }, ['username'])));
  assert.deepEqual(popup.logins().map(([title]) => title), ['First', 'Second']);
  assert.equal(popup.logins().flat().includes('last pick'), false);
  assert.deepEqual(popup.selected(), [true, false]);
});

test('an entry the answer does not list is not invented', async () => {
  const popup = await loadPopup(answering(withPrevious(TWO, { db: 'work', uuid: 'gone' }, ['password'])));
  assert.deepEqual(popup.logins().map(([title]) => title), ['First', 'Second']);
  assert.equal(popup.logins().flat().includes('last pick'), false);
});

test('an entry in another database with the same uuid is not it', async () => {
  const popup = await loadPopup(answering(withPrevious(TWO, { db: 'archive', uuid: 'u2' }, ['password'])));
  assert.deepEqual(popup.logins().map(([title]) => title), ['First', 'Second']);
});

test('without a previous pick the order is kpa\'s, with no note', async () => {
  const popup = await loadPopup(answering(loginsAnswer(TWO, [], pageWith('password'))));
  assert.deepEqual(popup.logins().map(([title]) => title), ['First', 'Second']);
  assert.equal(popup.logins().flat().includes('last pick'), false);
});

test('a search cleared brings the page\'s logins back with it first', async () => {
  const popup = await loadPopup({
    ask: (message) => (message.type === 'search'
      ? { v: 3, ok: true, results: [{ db: 'personal', uuid: 'r1', title: 'Result', has: ['password'], matches_origin: false }] }
      : withPrevious(TWO, { db: 'work', uuid: 'u2' }, ['password'])),
  });
  popup.type('res');
  await settle();
  assert.deepEqual(popup.logins().map(([title]) => title), ['Result']);
  popup.type('');
  await settle();
  assert.deepEqual(popup.logins().map(([title]) => title), ['Second', 'First']);
  assert.deepEqual(popup.selected(), [true, false]);
});

test('a search result is not marked, even when it is that entry', async () => {
  const popup = await loadPopup({
    ask: (message) => (message.type === 'search'
      ? { v: 3, ok: true, results: [{ db: 'work', uuid: 'u2', title: 'Second', has: ['password'], matches_origin: true }] }
      : withPrevious(TWO, { db: 'work', uuid: 'u2' }, ['password'])),
  });
  popup.type('sec');
  await settle();
  assert.equal(popup.logins().flat().includes('last pick'), false);
});

test('the settings button opens the options page and closes the popup', async () => {
  const popup = await loadPopup(answering(loginsAnswer([])));
  assert.equal(popup.optionsOpened(), 0);
  popup.clickSettings();
  assert.equal(popup.optionsOpened(), 1);
  assert.equal(popup.closed(), false);
  await settle();
  assert.equal(popup.closed(), true);
});

test('the settings button leaves the focus where it was and keeps its keys', async () => {
  const popup = await loadPopup(answering(loginsAnswer([
    { db: 'personal', uuid: 'u1', title: 'Example', username: 'alice', has: ['password'] },
  ])));
  assert.equal(popup.searchFocused(), false);
  // Enter on the button clicks it; it doesn't pick the selected login.
  popup.pressOnSettings('Enter');
  assert.deepEqual(popup.sent, [{ type: 'logins', tabId: 7 }]);
  // The list's keys don't act while the button has the focus.
  assert.equal(popup.pressOnSettings('/').prevented, false);
  assert.equal(popup.searchFocused(), false);
  // Esc still closes the popup.
  popup.pressOnSettings('Escape');
  assert.equal(popup.closed(), true);
});

// A one-pixel PNG, as base64.
const PNG = 'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==';
const ID_A = '11111111-1111-1111-1111-111111111111';
const ID_B = '22222222-2222-2222-2222-222222222222';

const entry = (title, icon) => ({
  db: 'personal', uuid: `u-${title}`, title, has: ['password'], ...(icon && { icon }),
});

test('a line has an icon column between its number and its title', async () => {
  const html = fs.readFileSync(path.join(__dirname, '..', 'popup.html'), 'utf8');
  assert.match(html, /\.login \{ grid-template-columns: 22px 18px 1fr auto auto; \}/);
  assert.match(html, /\.unlock \{ grid-template-columns: 22px 1fr; /);
  const popup = await loadPopup(answering(loginsAnswer([entry('Example')])));
  const classes = popup.line(0).children.map((child) => child.className);
  assert.deepEqual(classes.slice(0, 3), ['number', 'icon glyph', 'who']);
});

test('a custom icon is drawn as an image, with no alt text, from the answer\'s icons', async () => {
  const popup = await loadPopup(answering({
    ...loginsAnswer([
      entry('One', { custom: ID_A }),
      entry('Shared', { custom: ID_A }),
      entry('Other', { custom: ID_B }),
    ]),
    icons: {
      [ID_A]: { mime: 'image/png', data: PNG },
      [ID_B]: { mime: 'image/gif', data: 'R0lGODlhAQABAAAAACw=' },
    },
  }));
  assert.deepEqual(popup.icons(), [
    { src: `data:image/png;base64,${PNG}`, alt: '' },
    { src: `data:image/png;base64,${PNG}`, alt: '' },
    { src: 'data:image/gif;base64,R0lGODlhAQABAAAAACw=', alt: '' },
  ]);
});

test('search results draw their icons too', async () => {
  const popup = await searchingPopup({
    searching: () => found([
      { db: 'personal', uuid: 'u1', title: 'Shop', has: ['password'], matches_origin: true, icon: { custom: ID_A } },
      { db: 'personal', uuid: 'u2', title: 'Plain', has: ['password'], matches_origin: false },
    ], { icons: { [ID_A]: { mime: 'image/jpeg', data: PNG } } }),
  });
  popup.type('s');
  await settle();
  assert.deepEqual(popup.icons(), [{ src: `data:image/jpeg;base64,${PNG}`, alt: '' }, 'key']);
});

test('a line without a custom icon shows the key, standard icons included', async () => {
  const popup = await loadPopup(answering(loginsAnswer([
    entry('None'),
    entry('Standard', { standard: 5 }),
    // An icon the answer doesn't hold, as when it was past the budget.
    entry('Missing', { custom: ID_A }),
  ])));
  assert.deepEqual(popup.icons(), ['key', 'key', 'key']);
  assert.equal(popup.imagesMade(), 0);
});

test('an image of the wrong type or with bad base64 is not drawn', async () => {
  const bad = [
    { mime: 'image/svg+xml', data: PNG },
    { mime: 'image/png; charset=x', data: PNG },
    { mime: 'IMAGE/PNG', data: PNG },
    { mime: 'text/html', data: PNG },
    { mime: 'image/png', data: 'not base64!' },
    { mime: 'image/png', data: `${PNG}"onerror="x` },
    { mime: 'image/png', data: 'abc' },
    { mime: 'image/png', data: '' },
    { mime: 'image/png', data: 42 },
    { mime: 'image/png' },
    null,
    'image/png',
  ];
  const ids = bad.map((_, index) => `00000000-0000-0000-0000-${String(index).padStart(12, '0')}`);
  const popup = await loadPopup(answering({
    ...loginsAnswer(ids.map((id, index) => entry(`Bad ${index}`, { custom: id }))),
    icons: Object.fromEntries(ids.map((id, index) => [id, bad[index]])),
  }));
  assert.deepEqual(popup.icons(), bad.map(() => 'key'));
  assert.equal(popup.imagesMade(), 0);
});

test('an icon named like a property of every object is not looked up there', async () => {
  const popup = await loadPopup(answering({
    ...loginsAnswer([entry('Odd', { custom: 'constructor' }), entry('Odder', { custom: 7 })]),
    icons: {},
  }));
  assert.deepEqual(popup.icons(), ['key', 'key']);
});
