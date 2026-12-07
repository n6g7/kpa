// The pick that carries over to the next page: when the background keeps it,
// when it offers it, and when it lets go.

const assert = require('node:assert/strict');
const { test } = require('node:test');
const { contentScriptSender, loadBackground, settle } = require('./helpers');

const PAGE = 'https://example.com/login';
const SECRET = 'correct horse battery';

const login = (uuid, title) => ({ db: 'personal', uuid, title, username: `user-${uuid}`, has: ['username', 'password'] });
const listing = (...logins) => ({ v: 3, ok: true, logins, locked: [] });
const FIRST = login('u1', 'First');
const SECOND = login('u2', 'Second');

const pick = (entry, tabId = 3) => ({
  type: 'fill', tabId, origin: 'https://example.com', db: entry.db, uuid: entry.uuid, fields: ['username'],
});
const FILL_ANSWER = { v: 3, ok: true, values: { username: 'alice', password: SECRET, totp: '123456' } };

// What writing into the page gives back.
const wrote = (...written) => ({ written, left: [] });

// Sends `message` and has the host answer the connection it opens.
async function exchange(background, message, answer) {
  const answered = background.send(message);
  await settle();
  background.chrome.ports.at(-1).answer(answer);
  return answered;
}

// A pick of `entry`, where writing into the page gives `result`.
async function picked(background, entry, result, tabId = 3) {
  background.chrome.injectionResult = (what, args) => {
    if (what !== 'function') {
      return undefined;
    }
    return args ? result : 'https://example.com';
  };
  return exchange(background, pick(entry, tabId), FILL_ANSWER);
}

const listed = (background, answer = listing(FIRST, SECOND), tabId = 3) => exchange(background, { type: 'logins', tabId }, answer);

test('a pick that wrote a username is offered on the tab\'s next page, when kpa lists it there too', async () => {
  const background = loadBackground({ 3: PAGE });
  await picked(background, SECOND, wrote('username'));
  const reply = await listed(background);
  assert.deepEqual(reply.previous, { db: 'personal', uuid: 'u2' });
  // The order is kpa's: the popup is the one that puts it first.
  assert.deepEqual(reply.logins.map((each) => each.uuid), ['u1', 'u2']);
});

test('only the entry\'s database and uuid are kept, and the time', async () => {
  const background = loadBackground({ 3: PAGE });
  await picked(background, SECOND, wrote('username'));
  assert.deepEqual(Object.keys(background.chrome.stored), ['pick-3']);
  assert.deepEqual(background.chrome.stored['pick-3'], { db: 'personal', uuid: 'u2', at: background.chrome.now });
  const kept = JSON.stringify(background.chrome.stored);
  for (const value of ['Second', 'user-u2', 'alice', SECRET, '123456']) {
    assert.equal(kept.includes(value), false, `${value} is kept`);
  }
});

test('it is not offered when kpa does not list the entry for the page', async () => {
  const background = loadBackground({ 3: PAGE });
  await picked(background, SECOND, wrote('username'));
  const reply = await listed(background, listing(FIRST));
  assert.equal('previous' in reply, false);
});

test('it is not offered when kpa lists the same uuid in another database', async () => {
  const background = loadBackground({ 3: PAGE });
  await picked(background, SECOND, wrote('username'));
  const reply = await listed(background, listing(FIRST, { ...SECOND, db: 'work' }));
  assert.equal('previous' in reply, false);
});

test('nothing is searched for on its behalf: the request is the logins\' alone', async () => {
  const background = loadBackground({ 3: PAGE });
  await picked(background, SECOND, wrote('username'));
  await listed(background, listing(FIRST));
  assert.deepEqual(background.chrome.ports.map((port) => port.posted.map((request) => request.op)), [['fill'], ['logins']]);
});

test('it is for the tab it was picked in', async () => {
  const background = loadBackground({ 3: PAGE, 4: PAGE });
  await picked(background, SECOND, wrote('username'));
  const other = await listed(background, listing(FIRST, SECOND), 4);
  assert.equal('previous' in other, false);
  assert.deepEqual((await listed(background)).previous, { db: 'personal', uuid: 'u2' });
});

test('it is offered again by every listing until it expires, and then it is gone', async () => {
  const background = loadBackground({ 3: PAGE });
  await picked(background, SECOND, wrote('username'));
  assert.ok((await listed(background)).previous);
  background.chrome.now += 5 * 60 * 1000;
  assert.ok((await listed(background)).previous, 'five minutes after, it is still there');
  background.chrome.now += 1;
  assert.equal('previous' in await listed(background), false);
});

test('a clock that went back does not keep it', async () => {
  const background = loadBackground({ 3: PAGE });
  await picked(background, SECOND, wrote('username'));
  background.chrome.now -= 1000;
  assert.equal('previous' in await listed(background), false);
});

test('a pick that wrote a password ends it', async () => {
  const background = loadBackground({ 3: PAGE });
  await picked(background, SECOND, wrote('username'));
  await picked(background, FIRST, wrote('password'));
  assert.deepEqual(background.chrome.stored, {});
  assert.equal('previous' in await listed(background), false);
});

test('a pick that wrote a code ends it', async () => {
  const background = loadBackground({ 3: PAGE });
  await picked(background, SECOND, wrote('username'));
  await picked(background, FIRST, wrote('totp'));
  assert.deepEqual(background.chrome.stored, {});
});

test('a pick that wrote the username and the password is not kept at all', async () => {
  const background = loadBackground({ 3: PAGE });
  await picked(background, SECOND, wrote('username', 'password'));
  assert.deepEqual(background.chrome.stored, {});
});

test('another username pick replaces it', async () => {
  const background = loadBackground({ 3: PAGE });
  await picked(background, SECOND, wrote('username'));
  await picked(background, FIRST, wrote('username'));
  assert.deepEqual((await listed(background)).previous, { db: 'personal', uuid: 'u1' });
});

test('a pick that wrote nothing leaves it as it was', async () => {
  const background = loadBackground({ 3: PAGE });
  await picked(background, SECOND, wrote('username'));
  await picked(background, FIRST, { written: [], left: [{ kind: 'username', reason: 'gone' }] });
  assert.deepEqual((await listed(background)).previous, { db: 'personal', uuid: 'u2' });
});

test('a pick kpa refuses leaves it as it was', async () => {
  const background = loadBackground({ 3: PAGE });
  await picked(background, SECOND, wrote('username'));
  const reply = await exchange(background, pick(FIRST), { v: 3, ok: false, error: 'not_found' });
  assert.equal(reply.ok, false);
  assert.deepEqual((await listed(background)).previous, { db: 'personal', uuid: 'u2' });
});

test('a pick for a page that moved on leaves it as it was', async () => {
  const background = loadBackground({ 3: PAGE });
  await picked(background, SECOND, wrote('username'));
  const reply = await background.send({ ...pick(FIRST), origin: 'https://elsewhere.example' });
  assert.equal(reply.error, 'origin_changed');
  assert.deepEqual(Object.keys(background.chrome.stored), ['pick-3']);
});

test('a write drops the picks that have expired, those of closed tabs among them', async () => {
  const background = loadBackground({ 3: PAGE, 4: PAGE, 5: PAGE });
  await picked(background, SECOND, wrote('username'), 3);
  await picked(background, FIRST, wrote('username'), 4);
  assert.deepEqual(Object.keys(background.chrome.stored).sort(), ['pick-3', 'pick-4']);
  background.chrome.now += 5 * 60 * 1000 + 1;
  await picked(background, FIRST, wrote('username'), 5);
  assert.deepEqual(Object.keys(background.chrome.stored), ['pick-5']);
});

test('a write keeps the picks that have not', async () => {
  const background = loadBackground({ 3: PAGE, 4: PAGE });
  await picked(background, SECOND, wrote('username'), 3);
  background.chrome.now += 5 * 60 * 1000;
  await picked(background, FIRST, wrote('username'), 4);
  assert.deepEqual(Object.keys(background.chrome.stored).sort(), ['pick-3', 'pick-4']);
});

test('a pick that ends a sign-in drops the expired ones too', async () => {
  const background = loadBackground({ 3: PAGE, 4: PAGE });
  await picked(background, SECOND, wrote('username'), 3);
  background.chrome.now += 5 * 60 * 1000 + 1;
  await picked(background, FIRST, wrote('password'), 4);
  assert.deepEqual(background.chrome.stored, {});
});

test('a pick that wrote nothing is no write: nothing is dropped', async () => {
  const background = loadBackground({ 3: PAGE, 4: PAGE });
  await picked(background, SECOND, wrote('username'), 3);
  background.chrome.now += 5 * 60 * 1000 + 1;
  await picked(background, FIRST, { written: [], left: [] }, 4);
  assert.deepEqual(Object.keys(background.chrome.stored), ['pick-3']);
});

test('other items in the storage are left alone, and a pick that is none is dropped', async () => {
  const background = loadBackground({ 3: PAGE });
  background.chrome.stored.setting = { db: 'x', uuid: 'y', at: 0 };
  background.chrome.stored['pick-9'] = 'garbage';
  await picked(background, SECOND, wrote('username'), 3);
  assert.deepEqual(Object.keys(background.chrome.stored).sort(), ['pick-3', 'setting']);
});

test('a storage that fails does not fail the pick, and offers nothing', async () => {
  const background = loadBackground({ 3: PAGE });
  const failing = async () => { throw new Error('storage is gone'); };
  Object.assign(background.chrome.storage.session, { get: failing, set: failing, remove: failing });
  const reply = await picked(background, SECOND, wrote('username'));
  assert.deepEqual([reply.ok, reply.written], [true, ['username']]);
  const answer = await listed(background);
  assert.equal(answer.ok, true);
  assert.equal('previous' in answer, false);
});

test('whatever is in the storage that is not a pick is offered to no one', async () => {
  const background = loadBackground({ 3: PAGE });
  for (const odd of [null, 'u2', { db: 5, uuid: 'u2', at: background.chrome.now }, { db: 'personal', uuid: 'u2' }]) {
    background.chrome.stored['pick-3'] = odd;
    assert.equal('previous' in await listed(background), false, JSON.stringify(odd));
  }
});

test('only the popup tells it anything: a page\'s script gets no answer and keeps nothing', async () => {
  const background = loadBackground({ 3: PAGE });
  const fromPage = contentScriptSender(3, PAGE);
  const { kept, answered } = background.refused(pick(SECOND), fromPage);
  await settle();
  assert.equal(kept, false);
  assert.equal(answered, false);
  assert.equal(background.chrome.ports.length, 0);
  assert.deepEqual(background.chrome.stored, {});
  // Nor can a page's script ask what the tab holds.
  await picked(background, SECOND, wrote('username'));
  const asked = background.refused({ type: 'logins', tabId: 3 }, fromPage);
  assert.equal(asked.answered, false);
});
