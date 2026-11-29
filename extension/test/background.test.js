const assert = require('node:assert/strict');
const { test } = require('node:test');
const { POPUP_SENDER, loadBackground, settle } = require('./helpers');

const LOGINS_ANSWER = {
  v: 1,
  ok: true,
  logins: [{ db: 'personal', uuid: 'u1', title: 'Example', username: 'alice', has: ['username', 'password'] }],
  locked: ['work'],
};

// Sends `message` and has the host answer the connection it opens.
async function exchange(background, message, answer) {
  const answered = background.send(message);
  await settle();
  const port = background.chrome.ports.at(-1);
  port.answer(answer);
  return { port, reply: await answered };
}

test('logins: one request on the host `kpa`, for the tab\'s origin', async () => {
  const background = loadBackground({ 3: 'https://example.com/login?next=/a#top' });
  const { port, reply } = await exchange(background, { type: 'logins', tabId: 3 }, LOGINS_ANSWER);

  assert.equal(background.chrome.ports.length, 1);
  assert.equal(port.name, 'kpa');
  assert.deepEqual(port.posted, [{ v: 1, origin: 'https://example.com', op: 'logins' }]);
  assert.deepEqual(reply, { ...LOGINS_ANSWER, page: null });
});

test('the connection closes once the host has answered', async () => {
  const background = loadBackground({ 3: 'https://example.com/' });
  const { port } = await exchange(background, { type: 'logins', tabId: 3 }, LOGINS_ANSWER);
  assert.equal(port.disconnected, true);
});

test('every request gets a connection of its own', async () => {
  const background = loadBackground({ 3: 'https://example.com/' });
  await exchange(background, { type: 'logins', tabId: 3 }, LOGINS_ANSWER);
  await exchange(background, { type: 'logins', tabId: 3 }, LOGINS_ANSWER);
  assert.equal(background.chrome.ports.length, 2);
  assert.notEqual(background.chrome.ports[0], background.chrome.ports[1]);
});

test('unlock: the database and the tab\'s origin', async () => {
  const background = loadBackground({ 3: 'https://login.example.com/' });
  const { port, reply } = await exchange(
    background,
    { type: 'unlock', tabId: 3, db: 'work' },
    { v: 1, ok: true },
  );
  assert.deepEqual(port.posted, [{ v: 1, origin: 'https://login.example.com', op: 'unlock', db: 'work' }]);
  assert.deepEqual(reply, { v: 1, ok: true });
});

test('the origin is as the browser holds it: scheme, host, port', async () => {
  const urls = {
    1: 'http://example.com/a',
    2: 'https://example.com:8443/a',
    3: 'https://example.com:443/a',
    4: 'https://user:pass@example.com/a',
    5: 'https://bücher.example/a',
  };
  const background = loadBackground(urls);
  const origins = [];
  for (const tabId of Object.keys(urls).map(Number)) {
    const { port } = await exchange(background, { type: 'logins', tabId }, LOGINS_ANSWER);
    origins.push(port.posted[0].origin);
  }
  assert.deepEqual(origins, [
    'http://example.com',
    'https://example.com:8443',
    'https://example.com',
    'https://example.com',
    'https://xn--bcher-kva.example',
  ]);
});

test('the origin comes from the browser, not from the message', async () => {
  const background = loadBackground({ 3: 'https://example.com/' });
  const { port } = await exchange(
    background,
    { type: 'logins', tabId: 3, origin: 'https://evil.example', v: 9, op: 'fill' },
    LOGINS_ANSWER,
  );
  assert.deepEqual(port.posted, [{ v: 1, origin: 'https://example.com', op: 'logins' }]);
});

test('a page that isn\'t http or https is answered without asking kpa', async () => {
  const background = loadBackground({
    1: 'chrome://settings/',
    2: 'file:///etc/hostname',
    3: 'about:blank',
    4: 'moz-extension://abc/popup.html',
    5: undefined,
  });
  for (const tabId of [1, 2, 3, 4, 5, 6]) {
    const reply = await background.send({ type: 'logins', tabId });
    assert.deepEqual(reply, { v: 1, ok: false, error: 'unsupported_page' }, `tab ${tabId}`);
  }
  assert.equal(background.chrome.ports.length, 0);
});

test('a message of a type it doesn\'t know is refused', async () => {
  const background = loadBackground({ 3: 'https://example.com/' });
  const reply = await background.send({ type: 'fill', tabId: 3 });
  assert.deepEqual(reply, { v: 1, ok: false, error: 'malformed_request' });
  assert.equal(background.chrome.ports.length, 0);
});

const FOUND = {
  signup: false,
  fields: [{ kind: 'username', color: '#1a73e8' }, { kind: 'password', color: '#e37400' }],
};

function loadBackgroundWithFind(tabs) {
  const background = loadBackground(tabs);
  background.chrome.injectionResult = (file) => (file === 'find.js' ? FOUND : undefined);
  return background;
}

test('a match: the find script runs in the tab, and the popup gets what it found', async () => {
  const background = loadBackgroundWithFind({ 3: 'https://example.com/' });
  background.openPopup();
  const { reply } = await exchange(background, { type: 'logins', tabId: 3 }, LOGINS_ANSWER);
  assert.deepEqual(background.chrome.injections, [{ tabId: 3, files: ['find.js'] }]);
  assert.deepEqual(reply, { ...LOGINS_ANSWER, page: FOUND });
});

test('the find script runs only after kpa has answered with a match', async () => {
  const background = loadBackgroundWithFind({ 3: 'https://example.com/' });
  background.openPopup();
  const answered = background.send({ type: 'logins', tabId: 3 });
  await settle();
  assert.deepEqual(background.chrome.injections, []);
  background.chrome.ports[0].answer(LOGINS_ANSWER);
  await answered;
  assert.equal(background.chrome.injections.length, 1);
});

test('nothing is injected when kpa has no login, or an error', async () => {
  const background = loadBackgroundWithFind({ 3: 'https://example.com/', 4: 'chrome://settings/' });
  background.openPopup();
  const answers = [
    { v: 1, ok: true, logins: [], locked: ['work'] },
    { v: 1, ok: false, error: 'no_display' },
    { v: 1, ok: false, error: 'daemon_unreachable' },
  ];
  for (const answer of answers) {
    await exchange(background, { type: 'logins', tabId: 3 }, answer);
  }
  await background.send({ type: 'logins', tabId: 4 });
  await exchange(background, { type: 'unlock', tabId: 3, db: 'work' }, { v: 1, ok: true });
  assert.deepEqual(background.chrome.injections, []);
});

test('a page the script can\'t run in leaves the logins, with no page', async () => {
  const background = loadBackground({ 3: 'https://example.com/' });
  background.openPopup();
  background.chrome.injectionResult = () => {
    throw new Error('Cannot access contents of the page.');
  };
  const { reply } = await exchange(background, { type: 'logins', tabId: 3 }, LOGINS_ANSWER);
  assert.deepEqual(reply, { ...LOGINS_ANSWER, page: null });
});

test('the outlines go when the popup closes', async () => {
  const background = loadBackgroundWithFind({ 3: 'https://example.com/' });
  const popup = background.openPopup();
  await exchange(background, { type: 'logins', tabId: 3 }, LOGINS_ANSWER);
  assert.deepEqual(background.chrome.injections.map((i) => i.files[0]), ['find.js']);
  popup.close();
  await settle();
  assert.deepEqual(background.chrome.injections.slice(1), [{ tabId: 3, files: ['clear.js'] }]);
});

test('a popup closed with nothing outlined touches no page', async () => {
  const background = loadBackgroundWithFind({ 3: 'https://example.com/' });
  const popup = background.openPopup();
  await exchange(background, { type: 'logins', tabId: 3 }, { v: 1, ok: true, logins: [], locked: [] });
  popup.close();
  await settle();
  assert.deepEqual(background.chrome.injections, []);
});

test('a popup closed before the answer comes leaves no outlines behind', async () => {
  const background = loadBackgroundWithFind({ 3: 'https://example.com/' });
  const popup = background.openPopup();
  const answered = background.send({ type: 'logins', tabId: 3 });
  await settle();
  popup.close();
  background.chrome.ports[0].answer(LOGINS_ANSWER);
  await answered;
  assert.deepEqual(background.chrome.injections.map((i) => i.files[0]), ['find.js', 'clear.js']);
});

test('the outlines stay while another popup is open', async () => {
  const background = loadBackgroundWithFind({ 3: 'https://example.com/' });
  const first = background.openPopup();
  background.openPopup();
  await exchange(background, { type: 'logins', tabId: 3 }, LOGINS_ANSWER);
  first.close();
  await settle();
  assert.deepEqual(background.chrome.injections.map((i) => i.files[0]), ['find.js']);
});

test('a connection that isn\'t the popup\'s is closed, and holds no outlines', async () => {
  const background = loadBackgroundWithFind({ 3: 'https://example.com/' });
  const port = background.openPopup({ id: 'abcdefgh', url: 'https://example.com/', tab: { id: 3 } });
  assert.equal(port.disconnected, true);
});

test('a script in a web page is refused: its message has a tab', async () => {
  const background = loadBackground({ 3: 'https://example.com/' });
  const sender = { ...POPUP_SENDER, tab: { id: 3, url: 'https://example.com/' } };
  const refused = background.refused({ type: 'logins', tabId: 3 }, sender);
  await settle();
  assert.equal(refused.kept, false);
  assert.equal(refused.answered, false);
  assert.equal(background.chrome.ports.length, 0);
});

test('another page of the extension is refused: only the popup asks', async () => {
  const background = loadBackground({ 3: 'https://example.com/' });
  for (const url of [
    'chrome-extension://abcdefgh/other.html',
    'chrome-extension://abcdefgh/popup.html?x=1',
    'https://example.com/popup.html',
    undefined,
  ]) {
    const refused = background.refused({ type: 'unlock', tabId: 3, db: 'work' }, { id: 'abcdefgh', url });
    await settle();
    assert.equal(refused.kept, false, String(url));
    assert.equal(refused.answered, false, String(url));
  }
  assert.equal(background.chrome.ports.length, 0);
});

test('kpa not running: the host\'s own answer comes through', async () => {
  const background = loadBackground({ 3: 'https://example.com/' });
  const unreachable = { v: 1, ok: false, error: 'daemon_unreachable' };
  const { reply } = await exchange(background, { type: 'logins', tabId: 3 }, unreachable);
  assert.deepEqual(reply, unreachable);
});

test('a host that isn\'t installed: the browser\'s error, in Chromium', async () => {
  const background = loadBackground({ 3: 'https://example.com/' });
  const answered = background.send({ type: 'logins', tabId: 3 });
  await settle();
  background.chrome.ports[0].exitReportedInLastError('Specified native messaging host not found.');
  assert.deepEqual(await answered, {
    v: 1,
    ok: false,
    error: 'host_unavailable',
    detail: 'Specified native messaging host not found.',
  });
});

test('a host that isn\'t installed: the browser\'s error, in Firefox', async () => {
  const background = loadBackground({ 3: 'https://example.com/' });
  const answered = background.send({ type: 'logins', tabId: 3 });
  await settle();
  background.chrome.ports[0].exitReportedInPortError('No such native application kpa');
  assert.deepEqual(await answered, {
    v: 1,
    ok: false,
    error: 'host_unavailable',
    detail: 'No such native application kpa',
  });
});

test('the two kinds of unreachable stay apart', async () => {
  const background = loadBackground({ 3: 'https://example.com/' });
  const missingHost = background.send({ type: 'logins', tabId: 3 });
  await settle();
  background.chrome.ports[0].exitReportedInLastError('Native host has exited.');
  const noDaemon = await exchange(
    background,
    { type: 'logins', tabId: 3 },
    { v: 1, ok: false, error: 'daemon_unreachable' },
  );
  assert.equal((await missingHost).error, 'host_unavailable');
  assert.equal(noDaemon.reply.error, 'daemon_unreachable');
});

test('a connection that cannot be opened is a host that is unavailable', async () => {
  const background = loadBackground({ 3: 'https://example.com/' });
  background.chrome.runtime.connectNative = () => {
    throw new Error('Access to the specified native messaging host is forbidden.');
  };
  const reply = await background.send({ type: 'logins', tabId: 3 });
  assert.equal(reply.error, 'host_unavailable');
  assert.match(reply.detail, /forbidden/);
});

test('kpa on a newer protocol: its version, and the extension\'s', async () => {
  const background = loadBackground({ 3: 'https://example.com/' });
  const { reply } = await exchange(
    background,
    { type: 'logins', tabId: 3 },
    { v: 2, ok: false, error: 'version_mismatch' },
  );
  assert.deepEqual(reply, { v: 2, ok: false, error: 'version_mismatch', extension_v: 1 });
});

test('kpa on an older protocol: its version, and the extension\'s', async () => {
  const background = loadBackground({ 3: 'https://example.com/' });
  const { reply } = await exchange(
    background,
    { type: 'unlock', tabId: 3, db: 'work' },
    { v: 0, ok: false, error: 'version_mismatch' },
  );
  assert.deepEqual(reply, { v: 0, ok: false, error: 'version_mismatch', extension_v: 1 });
});

test('an unlock outlives the popup', async () => {
  const background = loadBackground({ 3: 'https://example.com/' });
  const replies = [];
  const [listener] = background.chrome.messageListeners;
  listener({ type: 'unlock', tabId: 3, db: 'work' }, POPUP_SENDER, (answer) => replies.push(answer));
  await settle();
  const [port] = background.chrome.ports;

  // The popup closes as kpa's prompt takes the focus, and the prompt stays up
  // a long while. The request stays open: nothing closes the connection.
  await settle();
  assert.equal(port.disconnected, false);
  assert.equal(port.posted.length, 1);

  // kpa answers once the prompt is answered. The popup's channel is long
  // closed, and the background ends the connection all the same.
  port.answer({ v: 1, ok: true });
  await settle();
  assert.equal(port.disconnected, true);
  assert.equal(replies.length, 1);
  assert.equal(replies[0].ok, true);
});
