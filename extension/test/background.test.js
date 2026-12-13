const assert = require('node:assert/strict');
const { test } = require('node:test');
const { POPUP_SENDER, loadBackground, settle } = require('./helpers');

const LOGINS_ANSWER = {
  v: 3,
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
  assert.deepEqual(port.posted, [{ v: 3, origin: 'https://example.com', op: 'logins' }]);
  assert.deepEqual(reply, { ...LOGINS_ANSWER, origin: 'https://example.com', page: null });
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
    { v: 3, ok: true },
  );
  assert.deepEqual(port.posted, [{ v: 3, origin: 'https://login.example.com', op: 'unlock', db: 'work' }]);
  assert.deepEqual(reply, { v: 3, ok: true });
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
  assert.deepEqual(port.posted, [{ v: 3, origin: 'https://example.com', op: 'logins' }]);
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
    assert.deepEqual(reply, { v: 3, ok: false, error: 'unsupported_page' }, `tab ${tabId}`);
  }
  assert.equal(background.chrome.ports.length, 0);
});

test('a message of a type it doesn\'t know is refused', async () => {
  const background = loadBackground({ 3: 'https://example.com/' });
  const reply = await background.send({ type: 'fill', tabId: 3 });
  assert.deepEqual(reply, { v: 3, ok: false, error: 'malformed_request' });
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
  const { reply } = await exchange(background, { type: 'logins', tabId: 3 }, LOGINS_ANSWER);
  assert.deepEqual(background.chrome.injections, [{ tabId: 3, files: ['finder.js', 'find.js'] }]);
  assert.deepEqual(reply, { ...LOGINS_ANSWER, origin: 'https://example.com', page: FOUND });
});

test('the find script runs only after kpa has answered with a match', async () => {
  const background = loadBackgroundWithFind({ 3: 'https://example.com/' });
  const answered = background.send({ type: 'logins', tabId: 3 });
  await settle();
  assert.deepEqual(background.chrome.injections, []);
  background.chrome.ports[0].answer(LOGINS_ANSWER);
  await answered;
  assert.equal(background.chrome.injections.length, 1);
});

test('nothing is injected when kpa has no login, or an error', async () => {
  const background = loadBackgroundWithFind({ 3: 'https://example.com/', 4: 'chrome://settings/' });
  const answers = [
    { v: 3, ok: true, logins: [], locked: ['work'] },
    { v: 3, ok: false, error: 'no_display' },
    { v: 3, ok: false, error: 'daemon_unreachable' },
  ];
  for (const answer of answers) {
    await exchange(background, { type: 'logins', tabId: 3 }, answer);
  }
  await background.send({ type: 'logins', tabId: 4 });
  await exchange(background, { type: 'unlock', tabId: 3, db: 'work' }, { v: 3, ok: true });
  assert.deepEqual(background.chrome.injections, []);
});

test('a page the script can\'t run in leaves the logins, with no page', async () => {
  const background = loadBackground({ 3: 'https://example.com/' });
  background.chrome.injectionResult = () => {
    throw new Error('Cannot access contents of the page.');
  };
  const { reply } = await exchange(background, { type: 'logins', tabId: 3 }, LOGINS_ANSWER);
  assert.deepEqual(reply, { ...LOGINS_ANSWER, origin: 'https://example.com', page: null });
});

test('a find script that throws is a warning in the service worker\'s console, with the error', async () => {
  const background = loadBackground({ 3: 'https://example.com/' });
  background.chrome.injectionResult = () => {
    throw new Error('Error in invocation of dom.openOrClosedShadowRoot(HTMLElement element)');
  };
  await exchange(background, { type: 'logins', tabId: 3 }, LOGINS_ANSWER);
  assert.equal(background.warnings.length, 1);
  assert.match(background.warnings[0], /kpa: the find script could not run in the tab:.*dom\.openOrClosedShadowRoot/);
});

test('a find script that ends with no result is a warning too', async () => {
  const background = loadBackground({ 3: 'https://example.com/' });
  background.chrome.injectionResult = () => undefined;
  const { reply } = await exchange(background, { type: 'logins', tabId: 3 }, LOGINS_ANSWER);
  assert.equal(reply.page, null);
  assert.deepEqual(background.warnings, ['kpa: the find script gave no result for the tab']);
});

test('a find script that finds the page warns of nothing', async () => {
  const background = loadBackgroundWithFind({ 3: 'https://example.com/' });
  await exchange(background, { type: 'logins', tabId: 3 }, LOGINS_ANSWER);
  assert.deepEqual(background.warnings, []);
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
  const unreachable = { v: 3, ok: false, error: 'daemon_unreachable' };
  const { reply } = await exchange(background, { type: 'logins', tabId: 3 }, unreachable);
  assert.deepEqual(reply, unreachable);
});

test('a host that isn\'t installed: the browser\'s error, in Chromium', async () => {
  const background = loadBackground({ 3: 'https://example.com/' });
  const answered = background.send({ type: 'logins', tabId: 3 });
  await settle();
  background.chrome.ports[0].exitReportedInLastError('Specified native messaging host not found.');
  assert.deepEqual(await answered, {
    v: 3,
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
    v: 3,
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
    { v: 3, ok: false, error: 'daemon_unreachable' },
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
    { v: 4, ok: false, error: 'version_mismatch' },
  );
  assert.deepEqual(reply, { v: 4, ok: false, error: 'version_mismatch', extension_v: 3 });
});

test('kpa on an older protocol: its version, and the extension\'s', async () => {
  const background = loadBackground({ 3: 'https://example.com/' });
  const { reply } = await exchange(
    background,
    { type: 'unlock', tabId: 3, db: 'work' },
    { v: 2, ok: false, error: 'version_mismatch' },
  );
  assert.deepEqual(reply, { v: 2, ok: false, error: 'version_mismatch', extension_v: 3 });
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
  port.answer({ v: 3, ok: true });
  await settle();
  assert.equal(port.disconnected, true);
  assert.equal(replies.length, 1);
  assert.equal(replies[0].ok, true);
});

// A pick of a login, for the fill tests.
const PICK = { type: 'fill', tabId: 3, origin: 'https://example.com', db: 'personal', uuid: 'u1', fields: ['username', 'password'] };
const SECRET = 'correct horse battery';
const FILL_ANSWER = { v: 3, ok: true, values: { username: 'alice', password: SECRET } };
const WRITTEN = { written: ['username', 'password'], left: [] };

// A background whose tab shows the page at `origin` when asked, and where
// writing into the page gives `written`.
function loadBackgroundForFill(tabs, written = WRITTEN) {
  const background = loadBackground(tabs);
  background.chrome.pageOrigin = 'https://example.com';
  background.chrome.injectionResult = (what, args) => {
    if (what !== 'function') {
      return undefined;
    }
    return args ? written : background.chrome.pageOrigin;
  };
  return background;
}

test('a pick asks kpa for the fields, then writes the values into the page', async () => {
  const background = loadBackgroundForFill({ 3: 'https://example.com/login' });
  const { port, reply } = await exchange(background, PICK, FILL_ANSWER);
  assert.deepEqual(port.posted, [{
    v: 3,
    origin: 'https://example.com',
    op: 'fill',
    db: 'personal',
    uuid: 'u1',
    fields: ['username', 'password'],
  }]);
  assert.deepEqual(background.chrome.injections, [
    { tabId: 3 },
    { tabId: 3, files: ['fill.js'] },
    { tabId: 3, args: [{ origin: 'https://example.com', values: FILL_ANSWER.values }] },
  ]);
  assert.deepEqual(reply, { v: 3, ok: true, ...WRITTEN });
});

test('the values go to the page and no further', async () => {
  const background = loadBackgroundForFill({ 3: 'https://example.com/' });
  const { reply } = await exchange(background, PICK, FILL_ANSWER);
  assert.equal(JSON.stringify(reply).includes(SECRET), false);
});

test('what was left alone comes back with the reason', async () => {
  const left = { written: ['username'], left: [{ kind: 'password', reason: 'too_short' }] };
  const background = loadBackgroundForFill({ 3: 'https://example.com/' }, left);
  const { reply } = await exchange(background, PICK, FILL_ANSWER);
  assert.deepEqual(reply, { v: 3, ok: true, ...left });
});

test('the origin is read again: a page that moved on is not filled', async () => {
  const background = loadBackgroundForFill({ 3: 'https://other.example/' });
  const reply = await background.send(PICK);
  assert.deepEqual(reply, { v: 3, ok: false, error: 'origin_changed' });
  assert.equal(background.chrome.ports.length, 0);
  assert.deepEqual(background.chrome.injections, []);
});

test('the origin sent is the browser\'s, not the popup\'s', async () => {
  const background = loadBackgroundForFill({ 3: 'https://example.com/' });
  const { port } = await exchange(background, { ...PICK, origin: 'https://example.com' }, FILL_ANSWER);
  assert.equal(port.posted[0].origin, 'https://example.com');
  const moved = loadBackgroundForFill({ 3: 'https://evil.example/' });
  assert.equal((await moved.send({ ...PICK, origin: 'https://example.com' })).error, 'origin_changed');
});

test('an error from kpa is passed on and nothing is written', async () => {
  for (const error of ['not_found', 'field_empty', 'stale', 'locked', 'no_display']) {
    const background = loadBackgroundForFill({ 3: 'https://example.com/' });
    const { reply } = await exchange(background, PICK, { v: 3, ok: false, error });
    assert.equal(reply.error, error);
    assert.deepEqual(background.chrome.injections, []);
  }
});

test('a version mismatch on a pick says which side is behind', async () => {
  const background = loadBackgroundForFill({ 3: 'https://example.com/' });
  const { reply } = await exchange(background, PICK, { v: 4, ok: false, error: 'version_mismatch' });
  assert.deepEqual(reply, { v: 4, ok: false, error: 'version_mismatch', extension_v: 3 });
});

test('a pick for no field, or one kpa doesn\'t fill, is refused before kpa is asked', async () => {
  const background = loadBackgroundForFill({ 3: 'https://example.com/' });
  for (const fields of [[], undefined, ['notes'], ['password', 'Password'], 'password']) {
    const reply = await background.send({ ...PICK, fields });
    assert.equal(reply.error, 'malformed_request', JSON.stringify(fields));
  }
  assert.equal(background.chrome.ports.length, 0);
});

test('a page the script can\'t write into is an error, not a silent success', async () => {
  const background = loadBackgroundForFill({ 3: 'https://example.com/' });
  const checked = background.chrome.injectionResult;
  background.chrome.injectionResult = (what, args) => {
    if (args) {
      throw new Error('Cannot access contents of the page.');
    }
    return checked(what, args);
  };
  const { reply } = await exchange(background, PICK, FILL_ANSWER);
  assert.deepEqual(reply, { v: 3, ok: false, error: 'fill_failed', detail: 'Cannot access contents of the page.' });
});

test('a pick on a page that isn\'t http or https goes nowhere', async () => {
  const background = loadBackgroundForFill({ 3: 'chrome://settings/' });
  const reply = await background.send(PICK);
  assert.equal(reply.error, 'unsupported_page');
  assert.equal(background.chrome.ports.length, 0);
});

// A browser that names documents: the listing says which one the logins are
// for, and a fill goes to that one alone.
const DOCUMENT = 'A1B2C3';

test('the listing says which document its logins are for', async () => {
  const background = loadBackground({ 3: 'https://example.com/' });
  background.chrome.documentId = DOCUMENT;
  const { reply } = await exchange(background, { type: 'logins', tabId: 3 }, LOGINS_ANSWER);
  assert.equal(reply.documentId, DOCUMENT);
});

test('a fill goes to the document the logins were listed for, and nowhere else', async () => {
  const background = loadBackgroundForFill({ 3: 'https://example.com/' });
  background.chrome.documentId = DOCUMENT;
  const { reply } = await exchange(background, { ...PICK, documentId: DOCUMENT }, FILL_ANSWER);
  assert.deepEqual(background.chrome.injections, [
    { tabId: 3, documentIds: [DOCUMENT], files: ['fill.js'] },
    { tabId: 3, documentIds: [DOCUMENT], args: [{ origin: 'https://example.com', values: FILL_ANSWER.values }] },
  ]);
  assert.deepEqual(reply, { v: 3, ok: true, ...WRITTEN });
});

// Chromium delivers an injection pinned to a replaced document to the document
// that replaced it, and says so in the result's `documentId`.
test('a first injection that landed in another document gets no values, and the popup lists again', async () => {
  const background = loadBackgroundForFill({ 3: 'https://example.com/' });
  background.chrome.documentId = 'D4E5F6';
  const { reply } = await exchange(background, { ...PICK, documentId: DOCUMENT }, FILL_ANSWER);
  assert.deepEqual(reply, { v: 3, ok: false, error: 'origin_changed' });
  assert.deepEqual(background.chrome.injections, [
    { tabId: 3, documentIds: [DOCUMENT], files: ['fill.js'] },
  ]);
});

test('a first injection that names no document is not taken for the listed one', async () => {
  const background = loadBackgroundForFill({ 3: 'https://example.com/' });
  const { reply } = await exchange(background, { ...PICK, documentId: DOCUMENT }, FILL_ANSWER);
  assert.deepEqual(reply, { v: 3, ok: false, error: 'origin_changed' });
  assert.equal(background.chrome.injections.some((injection) => injection.args), false);
});

// Both browsers report a script that threw as a result with an `error`, not as
// a rejection: `answers(injection)` is what `executeScript` answers for the
// injection (`injection.args` set for the one that carries the values).
function answeringWith(background, answers) {
  const executeScript = background.chrome.scripting.executeScript;
  background.chrome.scripting.executeScript = async (details) => {
    const [reported] = await executeScript(details);
    const answer = answers({ values: Boolean(details.args), reported });
    return [answer === undefined ? reported : { ...reported, ...answer }];
  };
}

test('a values injection that landed in another document says the tab moved, and does not say it wrote', async () => {
  const background = loadBackgroundForFill({ 3: 'https://example.com/' });
  background.chrome.documentId = DOCUMENT;
  // The tab moved on after the first injection: the one with the values lands
  // in the new document, whose world has no `kpaFill`.
  answeringWith(background, ({ values }) => (values
    ? { documentId: 'D4E5F6', result: null, error: { message: 'globalThis.kpaFill is not a function' } }
    : undefined));
  const { reply } = await exchange(background, { ...PICK, documentId: DOCUMENT }, FILL_ANSWER);
  assert.deepEqual(reply, { v: 3, ok: false, error: 'origin_changed' });
});

test('a values injection that threw in the listed document is a failed fill, with what it said', async () => {
  const background = loadBackgroundForFill({ 3: 'https://example.com/' });
  background.chrome.documentId = DOCUMENT;
  answeringWith(background, ({ values }) => (values
    ? { result: null, error: { message: 'Cannot read properties of null (reading \'origin\')' } }
    : undefined));
  const { reply } = await exchange(background, { ...PICK, documentId: DOCUMENT }, FILL_ANSWER);
  assert.deepEqual(reply, { v: 3, ok: false, error: 'fill_failed', detail: 'Cannot read properties of null (reading \'origin\')' });
});

test('a values injection that says nothing of what was written is a failed fill', async () => {
  for (const answer of [{ result: null }, { result: undefined }, { result: {} }, { result: { written: [] } }, { result: { written: 'username', left: [] } }]) {
    const background = loadBackgroundForFill({ 3: 'https://example.com/' });
    background.chrome.documentId = DOCUMENT;
    answeringWith(background, ({ values }) => (values ? answer : undefined));
    const { reply } = await exchange(background, { ...PICK, documentId: DOCUMENT }, FILL_ANSWER);
    assert.equal(reply.ok, false, JSON.stringify(answer));
    assert.equal(reply.error, 'fill_failed', JSON.stringify(answer));
    assert.equal(JSON.stringify(reply).includes(SECRET), false);
  }
});

test('a first injection that reports an error is a failed fill, and sends no values', async () => {
  const background = loadBackgroundForFill({ 3: 'https://example.com/' });
  background.chrome.documentId = DOCUMENT;
  answeringWith(background, ({ values }) => (values ? undefined : { error: 'The script did not load.' }));
  const { reply } = await exchange(background, { ...PICK, documentId: DOCUMENT }, FILL_ANSWER);
  assert.deepEqual(reply, { v: 3, ok: false, error: 'fill_failed', detail: 'The script did not load.' });
  assert.equal(background.chrome.injections.some((injection) => injection.args), false);
});

test('without document ids a values injection that threw is a failed fill', async () => {
  const background = loadBackgroundForFill({ 3: 'https://example.com/' });
  answeringWith(background, ({ values }) => (values ? { result: null, error: { message: 'kpaFill is not a function' } } : undefined));
  const { reply } = await exchange(background, PICK, FILL_ANSWER);
  assert.deepEqual(reply, { v: 3, ok: false, error: 'fill_failed', detail: 'kpaFill is not a function' });
});

test('a document that is gone when the values arrive gets none, and the popup lists again', async () => {
  const background = loadBackgroundForFill({ 3: 'https://example.com/' });
  const tabs = background.chrome.tabs;
  background.chrome.injectionResult = () => {
    throw new Error(`Invalid document id ${DOCUMENT}`);
  };
  // The tab has moved to another origin by the time the injection fails.
  const answered = background.send({ ...PICK, documentId: DOCUMENT });
  await settle();
  tabs.get = async (id) => ({ id, url: 'https://other.example/' });
  background.chrome.ports[0].answer(FILL_ANSWER);
  assert.deepEqual(await answered, { v: 3, ok: false, error: 'origin_changed' });
  assert.equal(background.chrome.injections.some((injection) => injection.args), false);
});

test('a document that is gone, with the origin the same, is a failed fill', async () => {
  const background = loadBackgroundForFill({ 3: 'https://example.com/' });
  background.chrome.injectionResult = () => {
    throw new Error(`Invalid document id ${DOCUMENT}`);
  };
  const { reply } = await exchange(background, { ...PICK, documentId: DOCUMENT }, FILL_ANSWER);
  assert.equal(reply.error, 'fill_failed');
  assert.match(reply.detail, /Invalid document id/);
});

test('a document id that isn\'t text is refused before kpa is asked', async () => {
  const background = loadBackgroundForFill({ 3: 'https://example.com/' });
  for (const documentId of [7, null, {}, ['a']]) {
    const reply = await background.send({ ...PICK, documentId });
    assert.equal(reply.error, 'malformed_request', JSON.stringify(documentId));
  }
  assert.equal(background.chrome.ports.length, 0);
});

test('without document ids the page\'s origin is checked before the values are sent', async () => {
  const background = loadBackgroundForFill({ 3: 'https://example.com/' });
  background.chrome.pageOrigin = 'https://other.example';
  const { reply } = await exchange(background, PICK, FILL_ANSWER);
  assert.deepEqual(reply, { v: 3, ok: false, error: 'origin_changed' });
  assert.equal(background.chrome.injections.some((injection) => injection.args || injection.files), false);
});

// Search: kpa answers a typed query with the entries that match it.

const SEARCH_ANSWER = {
  v: 3,
  ok: true,
  results: [
    { db: 'personal', uuid: 'u1', title: 'Example', username: 'alice', has: ['username', 'password'], host: 'example.com', matches_origin: true },
    { db: 'work', uuid: 'u9', title: 'Bare', has: ['password'], matches_origin: false },
  ],
};

test('search: the typed query goes to kpa with the tab\'s origin', async () => {
  const background = loadBackground({ 3: 'https://example.com/login' });
  const { port, reply } = await exchange(background, { type: 'search', tabId: 3, query: 'hub ex' }, SEARCH_ANSWER);
  assert.deepEqual(port.posted, [{ v: 3, origin: 'https://example.com', op: 'search', query: 'hub ex' }]);
  assert.deepEqual(reply, SEARCH_ANSWER);
  assert.deepEqual(background.chrome.injections, []);
});

test('search: a query that isn\'t text is refused before kpa is asked', async () => {
  const background = loadBackground({ 3: 'https://example.com/' });
  for (const query of [undefined, 7, null, ['a'], {}]) {
    const reply = await background.send({ type: 'search', tabId: 3, query });
    assert.equal(reply.error, 'malformed_request', JSON.stringify(query));
  }
  assert.equal(background.chrome.ports.length, 0);
});

test('search: a page that isn\'t http or https goes nowhere', async () => {
  const background = loadBackground({ 3: 'chrome://settings/' });
  const reply = await background.send({ type: 'search', tabId: 3, query: 'a' });
  assert.equal(reply.error, 'unsupported_page');
  assert.equal(background.chrome.ports.length, 0);
});

test('search: an error from kpa is passed on', async () => {
  for (const error of ['no_display', 'malformed_request', 'daemon_unreachable']) {
    const background = loadBackground({ 3: 'https://example.com/' });
    const { reply } = await exchange(background, { type: 'search', tabId: 3, query: 'a' }, { v: 3, ok: false, error });
    assert.equal(reply.error, error);
  }
});

test('search: a version mismatch says which side is behind', async () => {
  const background = loadBackground({ 3: 'https://example.com/' });
  const { reply } = await exchange(background, { type: 'search', tabId: 3, query: 'a' }, { v: 4, ok: false, error: 'version_mismatch' });
  assert.deepEqual(reply, { v: 4, ok: false, error: 'version_mismatch', extension_v: 3 });
});

test('search: only the popup may ask', async () => {
  const background = loadBackground({ 3: 'https://example.com/' });
  const refused = background.refused({ type: 'search', tabId: 3, query: 'a' }, { ...POPUP_SENDER, tab: { id: 3 } });
  await settle();
  assert.equal(refused.kept, false);
  assert.equal(refused.answered, false);
  assert.equal(background.chrome.ports.length, 0);
});

test('search: a page kpa had no login for is looked at once something is found, if asked', async () => {
  const background = loadBackgroundWithFind({ 3: 'https://example.com/' });
  background.chrome.documentId = DOCUMENT;
  const { reply } = await exchange(background, { type: 'search', tabId: 3, query: 'a', lookAtPage: true }, SEARCH_ANSWER);
  assert.deepEqual(background.chrome.injections, [{ tabId: 3, files: ['finder.js', 'find.js'] }]);
  assert.deepEqual(reply, { ...SEARCH_ANSWER, page: FOUND, documentId: DOCUMENT });
});

test('search: the page is left alone when nothing is found, or nothing is asked', async () => {
  const empty = loadBackgroundWithFind({ 3: 'https://example.com/' });
  await exchange(empty, { type: 'search', tabId: 3, query: 'a', lookAtPage: true }, { v: 3, ok: true, results: [] });
  const notAsked = loadBackgroundWithFind({ 3: 'https://example.com/' });
  await exchange(notAsked, { type: 'search', tabId: 3, query: 'a' }, SEARCH_ANSWER);
  const failed = loadBackgroundWithFind({ 3: 'https://example.com/' });
  await exchange(failed, { type: 'search', tabId: 3, query: 'a', lookAtPage: true }, { v: 3, ok: false, error: 'no_display' });
  for (const background of [empty, notAsked, failed]) {
    assert.deepEqual(background.chrome.injections, []);
  }
});

test('fill from a search: kpa is told, and skips only the URL rule', async () => {
  const background = loadBackgroundForFill({ 3: 'https://example.com/' });
  const { port, reply } = await exchange(background, { ...PICK, fromSearch: true }, FILL_ANSWER);
  assert.deepEqual(port.posted, [{
    v: 3,
    origin: 'https://example.com',
    op: 'fill',
    db: 'personal',
    uuid: 'u1',
    fields: ['username', 'password'],
    from_search: true,
  }]);
  assert.deepEqual(reply, { v: 3, ok: true, ...WRITTEN });
});

test('a fill that isn\'t from a search never says it is', async () => {
  const background = loadBackgroundForFill({ 3: 'https://example.com/' });
  const { port } = await exchange(background, { ...PICK, fromSearch: false }, FILL_ANSWER);
  assert.equal('from_search' in port.posted[0], false);
});

test('a fromSearch that isn\'t true or false is refused before kpa is asked', async () => {
  const background = loadBackgroundForFill({ 3: 'https://example.com/' });
  for (const fromSearch of ['yes', 1, null, {}]) {
    const reply = await background.send({ ...PICK, fromSearch });
    assert.equal(reply.error, 'malformed_request', JSON.stringify(fromSearch));
  }
  assert.equal(background.chrome.ports.length, 0);
});
