// The background's side of the badge: which content script it registers and
// when, who may tell it to refresh, and what the badge shows.

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { test } = require('node:test');
const {
  EXTENSION_ID, POPUP_SENDER, contentScriptSender, loadBackground, settle,
} = require('./helpers');

// The hosts the user is asked for, which the background registers the content
// script for.
const SITES = JSON.parse(fs.readFileSync(path.join(__dirname, '..', 'manifest.json'), 'utf8')).optional_host_permissions;
const LOGIN_PAGE = 'https://shop.example/login';

const login = (title) => ({ db: 'personal', uuid: `u-${title}`, title, username: 'alice', has: ['username', 'password'] });
const answerWith = (...titles) => ({ v: 2, ok: true, logins: titles.map(login), locked: [] });

// A background whose user has allowed the extension to look at every page, and
// whose tab 3 shows a login page with a content script that says so.
function watching(tabs = { 3: LOGIN_PAGE }) {
  const background = loadBackground(tabs);
  background.chrome.granted = true;
  for (const tabId of Object.keys(tabs)) {
    background.chrome.contentScripts[tabId] = () => ({ present: true });
  }
  return background;
}

// The content script of tab 3 tells the background; kpa answers the request
// that follows, if there is one. Resolves to the requests kpa got.
async function refreshAnswered(background, answer, tabId = 3) {
  background.refresh(tabId);
  await settle();
  const ports = background.chrome.ports.slice();
  if (answer !== undefined && ports.length > 0) {
    ports.at(-1).answer(answer);
    await settle();
  }
  return ports.map((port) => port.posted);
}

test('without the permission nothing is registered, injected or cleared', async () => {
  const background = loadBackground({ 3: LOGIN_PAGE, 4: 'https://other.example/' });
  background.chrome.runtime.onInstalled.fire({ reason: 'install' });
  background.chrome.runtime.onStartup.fire();
  await settle();
  assert.deepEqual(background.chrome.registered, []);
  assert.deepEqual(background.chrome.injections, []);
  assert.deepEqual(background.chrome.toTabs, []);
  assert.deepEqual(background.chrome.badges, {});
  assert.deepEqual(background.chrome.permissionsAsked, { origins: SITES });
});

test('without the permission a refresh from a content script never reaches kpa', async () => {
  const background = loadBackground({ 3: LOGIN_PAGE });
  background.chrome.contentScripts[3] = () => ({ present: true });
  const requests = await refreshAnswered(background, answerWith('Shop'));
  assert.deepEqual(requests, []);
  assert.equal(background.chrome.ports.length, 0);
  assert.deepEqual(background.chrome.toTabs, []);
  assert.deepEqual(background.chrome.badges, {});
});

test('with the permission, install and startup register the content script for http and https', async () => {
  for (const event of ['onInstalled', 'onStartup']) {
    const background = watching({ 3: LOGIN_PAGE });
    background.chrome.runtime[event].fire({ reason: 'update' });
    await settle();
    assert.deepEqual(background.chrome.registered, [{
      id: 'kpa-watch',
      matches: SITES,
      js: ['finder.js', 'watch.js'],
      runAt: 'document_idle',
    }], event);
  }
});

test('the content script is registered once, however often the browser says so', async () => {
  const background = watching();
  background.chrome.runtime.onInstalled.fire({ reason: 'update' });
  background.chrome.runtime.onStartup.fire();
  await background.grant();
  assert.equal(background.chrome.registered.length, 1);
});

test('a grant registers it and runs it in the open http and https pages, and no other', async () => {
  const background = loadBackground({
    3: LOGIN_PAGE,
    4: 'http://plain.example/',
    5: 'chrome://settings/',
    6: 'about:blank',
  });
  await background.grant();
  assert.equal(background.chrome.registered.length, 1);
  assert.deepEqual(background.chrome.injections, [
    { tabId: 3, files: ['finder.js', 'watch.js'] },
    { tabId: 4, files: ['finder.js', 'watch.js'] },
  ]);
});

test('a page that can\'t take the content script doesn\'t stop the others or the registration', async () => {
  const background = loadBackground({ 3: LOGIN_PAGE, 4: 'https://other.example/' });
  background.chrome.injectionResult = () => {
    throw new Error('The tab was discarded.');
  };
  await background.grant();
  assert.equal(background.chrome.registered.length, 1);
  assert.equal(background.chrome.injections.length, 2);
});

test('a revocation unregisters it, stops the copies in open pages and clears every badge', async () => {
  const background = watching({ 3: LOGIN_PAGE, 4: 'https://other.example/', 5: 'chrome://settings/' });
  await background.grant();
  background.chrome.badges = { 3: { text: '2' }, 4: { text: '1' } };
  await background.revoke();
  assert.deepEqual(background.chrome.registered, []);
  assert.deepEqual(background.chrome.toTabs.map(([tabId, message]) => [tabId, message]), [
    [3, { type: 'stop' }],
    [4, { type: 'stop' }],
    [5, { type: 'stop' }],
  ]);
  assert.deepEqual(
    Object.fromEntries(Object.entries(background.chrome.badges).map(([tabId, badge]) => [tabId, badge.text])),
    { 3: '', 4: '', 5: '' },
  );
});

test('a revocation with nothing registered leaves the tabs alone', async () => {
  const background = loadBackground({ 3: LOGIN_PAGE });
  await background.revoke();
  assert.deepEqual(background.chrome.toTabs, []);
  assert.deepEqual(background.chrome.badges, {});
});

test('a grant and a revocation close together end as the last of them', async () => {
  const background = loadBackground({ 3: LOGIN_PAGE });
  // The browser answers the first question late, after the second.
  let release;
  const answers = [new Promise((resolve) => { release = resolve; }), Promise.resolve(false)];
  background.chrome.permissions.contains = () => answers.shift();
  background.chrome.permissions.onAdded.fire({});
  background.chrome.permissions.onRemoved.fire({});
  await settle();
  release(true);
  await settle();
  assert.deepEqual(background.chrome.registered, []);
});

test('after a revocation a refresh never reaches kpa', async () => {
  const background = watching();
  await background.grant();
  await background.revoke();
  const requests = await refreshAnswered(background, answerWith('Shop'));
  assert.deepEqual(requests, []);
});

test('the count is the badge, in the password halo\'s orange with dark text, from one request for the tab\'s origin', async () => {
  const background = watching();
  const requests = await refreshAnswered(background, answerWith('Shop', 'Shop (old)'));
  assert.deepEqual(requests, [[{ v: 2, origin: 'https://shop.example', op: 'logins' }]]);
  assert.deepEqual(background.chrome.badges[3], { text: '2', color: '#f29d04', textColor: '#1b1b1f' });
  assert.equal(background.chrome.ports[0].name, 'kpa');
  assert.equal(background.chrome.ports[0].disconnected, true);
});

test('the content script is asked in its top frame', async () => {
  const background = watching();
  await refreshAnswered(background, answerWith('Shop'));
  assert.deepEqual(background.chrome.toTabs[0], [3, { type: 'has-login-form' }, { frameId: 0 }]);
});

// The WCAG contrast ratio of two `#rrggbb` colours.
function contrast(a, b) {
  const luminance = (hex) => {
    const [r, g, b2] = [1, 3, 5].map((at) => {
      const channel = parseInt(hex.slice(at, at + 2), 16) / 255;
      return channel <= 0.03928 ? channel / 12.92 : ((channel + 0.055) / 1.055) ** 2.4;
    });
    return 0.2126 * r + 0.7152 * g + 0.0722 * b2;
  };
  const [light, dark] = [luminance(a), luminance(b)].sort((x, y) => y - x);
  return (light + 0.05) / (dark + 0.05);
}

test('the badge is the middle light of a password field\'s halo in the page, and its text reads on it', async () => {
  const find = fs.readFileSync(path.join(__dirname, '..', 'find.js'), 'utf8');
  const [, middle] = /const MIDS = \{[^}]*password: '(#[0-9a-f]{6})'/.exec(find);
  const background = watching();
  await refreshAnswered(background, answerWith('Shop'));
  const { color, textColor } = background.chrome.badges[3];
  assert.equal(color, middle);
  assert.ok(contrast(color, textColor) >= 4.5, `${textColor} on ${color} is ${contrast(color, textColor).toFixed(1)}:1`);
  assert.ok(contrast(color, '#ffffff') < 4.5, 'white would do, and the test is out of date');
});

test('a count over 99 shows as 99+', async () => {
  const background = watching();
  const many = Array.from({ length: 120 }, (_, i) => `Entry ${i}`);
  await refreshAnswered(background, answerWith(...many));
  assert.equal(background.chrome.badges[3].text, '99+');
});

test('no login, or only locked databases, is no badge', async () => {
  const background = watching();
  background.chrome.badges[3] = { text: '2' };
  await refreshAnswered(background, { v: 2, ok: true, logins: [], locked: ['work'] });
  assert.equal(background.chrome.badges[3].text, '');
});

test('every error of kpa\'s or the extension\'s is no badge', async () => {
  for (const answer of [
    { v: 2, ok: false, error: 'no_display' },
    { v: 2, ok: false, error: 'daemon_unreachable' },
    { v: 2, ok: false, error: 'malformed_request' },
    { v: 3, ok: false, error: 'version_mismatch' },
    { v: 2, ok: false, error: 'unknown_db', db: 'personal' },
    { v: 2, ok: true },
  ]) {
    const background = watching();
    background.chrome.badges[3] = { text: '2' };
    await refreshAnswered(background, answer);
    assert.equal(background.chrome.badges[3].text, '', JSON.stringify(answer));
  }
});

test('a host that isn\'t installed is no badge, and no failure', async () => {
  const background = watching();
  background.chrome.badges[3] = { text: '2' };
  background.refresh(3);
  await settle();
  background.chrome.ports[0].exitReportedInLastError('Specified native messaging host not found.');
  await settle();
  assert.equal(background.chrome.badges[3].text, '');
});

test('a connection that can\'t be opened is no badge, and no failure', async () => {
  const background = watching();
  background.chrome.badges[3] = { text: '2' };
  background.chrome.runtime.connectNative = () => {
    throw new Error('Access to the specified native messaging host is forbidden.');
  };
  background.refresh(3);
  await settle();
  assert.equal(background.chrome.badges[3].text, '');
});

test('kpa is asked only when the content script says there is a login form', async () => {
  for (const script of [() => ({ present: false }), () => ({}), () => undefined, null]) {
    const background = watching();
    background.chrome.badges[3] = { text: '2' };
    if (script === null) {
      delete background.chrome.contentScripts[3];
    } else {
      background.chrome.contentScripts[3] = script;
    }
    const requests = await refreshAnswered(background, answerWith('Shop'));
    assert.deepEqual(requests, []);
    assert.equal(background.chrome.ports.length, 0);
    assert.equal(background.chrome.badges[3].text, '');
  }
});

test('a page that isn\'t http or https is no kpa request and no badge', async () => {
  const background = watching({ 3: 'chrome://settings/', 4: undefined });
  for (const tabId of [3, 4, 9]) {
    await refreshAnswered(background, answerWith('Shop'), tabId);
  }
  assert.equal(background.chrome.ports.length, 0);
});

test('a tab that moved to another origin while kpa answered gets no badge', async () => {
  const tabs = { 3: LOGIN_PAGE };
  const background = watching(tabs);
  background.refresh(3);
  await settle();
  tabs[3] = 'https://other.example/';
  background.chrome.ports[0].answer(answerWith('Shop'));
  await settle();
  assert.equal(background.chrome.badges[3], undefined);
});

test('a page that lost its form, or was replaced by one without a content script, while kpa answered gets no badge', async () => {
  for (const change of [
    (chrome) => { chrome.contentScripts[3] = () => ({ present: false }); },
    (chrome) => { delete chrome.contentScripts[3]; },
  ]) {
    const background = watching();
    background.refresh(3);
    await settle();
    change(background.chrome);
    background.chrome.ports[0].answer(answerWith('Shop'));
    await settle();
    assert.equal(background.chrome.badges[3], undefined);
  }
});

test('a tab that closed while kpa answered is no failure', async () => {
  const tabs = { 3: LOGIN_PAGE };
  const background = watching(tabs);
  background.chrome.action.setBadgeText = async () => {
    throw new Error('No tab with id: 3.');
  };
  background.refresh(3);
  await settle();
  background.chrome.ports[0].answer(answerWith('Shop'));
  await settle();
  assert.equal(background.chrome.ports[0].disconnected, true);
});

test('a refresh asks for the logins of the tab\'s own origin, whatever the message says', async () => {
  const background = watching({ 3: 'https://shop.example:8443/a?b#c' });
  const listener = background.chrome.messageListeners[0];
  listener(
    { type: 'refresh-badge', origin: 'https://evil.example', tabId: 9, op: 'fill' },
    contentScriptSender(3, 'https://shop.example:8443/a?b#c'),
    () => {},
  );
  await settle();
  assert.deepEqual(background.chrome.ports.map((port) => port.posted), [
    [{ v: 2, origin: 'https://shop.example:8443', op: 'logins' }],
  ]);
});

test('only the content script of a tab\'s top frame, in this extension, may ask for a refresh', async () => {
  const senders = {
    'a sub-frame': { ...contentScriptSender(3, LOGIN_PAGE), frameId: 7 },
    'a frame with no number': { ...contentScriptSender(3, LOGIN_PAGE), frameId: undefined },
    'another extension': { ...contentScriptSender(3, LOGIN_PAGE), id: 'someoneelse' },
    'no extension': { ...contentScriptSender(3, LOGIN_PAGE), id: undefined },
    'no tab': { id: EXTENSION_ID, frameId: 0, url: LOGIN_PAGE },
    'a page of the extension in a tab': contentScriptSender(3, `chrome-extension://${EXTENSION_ID}/options.html`),
    'a page with no URL': contentScriptSender(3, undefined),
    'a page that isn\'t http': contentScriptSender(3, 'file:///etc/hostname'),
  };
  for (const [name, sender] of Object.entries(senders)) {
    const background = watching();
    background.refresh(3, sender);
    await settle();
    assert.equal(background.chrome.ports.length, 0, name);
    assert.deepEqual(background.chrome.toTabs, [], name);
    assert.deepEqual(background.chrome.badges, {}, name);
  }
});

test('a content script\'s message of another type is ignored, and never answered', async () => {
  const background = watching();
  const listener = background.chrome.messageListeners[0];
  for (const message of [
    { type: 'logins', tabId: 3 },
    { type: 'unlock', tabId: 3, db: 'work' },
    { type: 'fill', tabId: 3, db: 'personal', uuid: 'u', fields: ['password'] },
    { type: 'search', tabId: 3, query: 'a' },
    { type: 'has-login-form' },
    {},
    undefined,
    null,
  ]) {
    let answered = false;
    const kept = listener(message, contentScriptSender(3, LOGIN_PAGE), () => { answered = true; });
    await settle();
    assert.equal(kept, false, JSON.stringify(message));
    assert.equal(answered, false, JSON.stringify(message));
  }
  assert.equal(background.chrome.ports.length, 0);
});

test('the popup\'s messages are answered as before, with the permission granted', async () => {
  const background = watching();
  const answered = background.send({ type: 'logins', tabId: 3 }, POPUP_SENDER);
  await settle();
  background.chrome.ports[0].answer({ v: 2, ok: true, logins: [], locked: [] });
  assert.deepEqual(await answered, { v: 2, ok: true, logins: [], locked: [], origin: 'https://shop.example' });
});

test('an unlock from the popup refreshes the tab\'s badge once the database is open', async () => {
  const background = watching();
  const answered = background.send({ type: 'unlock', tabId: 3, db: 'work' });
  await settle();
  assert.deepEqual(background.chrome.ports.map((port) => port.posted), [
    [{ v: 2, origin: 'https://shop.example', op: 'unlock', db: 'work' }],
  ]);
  assert.deepEqual(background.chrome.toTabs, []);

  background.chrome.ports[0].answer({ v: 2, ok: true });
  // The popup has its answer without waiting for the badge.
  assert.deepEqual(await answered, { v: 2, ok: true });
  await settle();
  assert.deepEqual(background.chrome.ports.map((port) => port.posted[0].op), ['unlock', 'logins']);
  background.chrome.ports[1].answer(answerWith('Shop', 'Work shop'));
  await settle();
  assert.equal(background.chrome.badges[3].text, '2');
});

test('an unlock that fails refreshes nothing', async () => {
  const background = watching();
  const answered = background.send({ type: 'unlock', tabId: 3, db: 'work' });
  await settle();
  background.chrome.ports[0].answer({ v: 2, ok: false, error: 'prompt_cancelled', db: 'work' });
  assert.equal((await answered).error, 'prompt_cancelled');
  await settle();
  assert.equal(background.chrome.ports.length, 1);
});

test('an unlock without the permission refreshes nothing', async () => {
  const background = loadBackground({ 3: LOGIN_PAGE });
  background.chrome.contentScripts[3] = () => ({ present: true });
  const answered = background.send({ type: 'unlock', tabId: 3, db: 'work' });
  await settle();
  background.chrome.ports[0].answer({ v: 2, ok: true });
  await answered;
  await settle();
  assert.equal(background.chrome.ports.length, 1);
  assert.deepEqual(background.chrome.badges, {});
});

// A background that records the time of each request it makes to kpa.
function timingRequests(background) {
  const times = [];
  const connect = background.chrome.runtime.connectNative;
  background.chrome.runtime.connectNative = (name) => {
    times.push(background.chrome.now);
    return connect(name);
  };
  return times;
}

// Answers every request not answered yet.
async function answerAll(background, answer) {
  for (const port of background.chrome.ports) {
    if (!port.answered) {
      port.answered = true;
      port.answer(answer);
    }
  }
  await settle();
}

test('20 refreshes in 100 ms ask kpa once, and once more for the last of them', async () => {
  const tabs = { 3: LOGIN_PAGE };
  const background = watching(tabs);
  for (let i = 0; i < 20; i++) {
    // The page moves to another origin along the way, so that the request for
    // the last refresh is told from the first.
    if (i === 10) {
      tabs[3] = 'https://other.example/';
    }
    background.refresh(3);
    await background.advance(5);
  }
  assert.deepEqual(background.chrome.ports.map((port) => port.posted), [
    [{ v: 2, origin: 'https://shop.example', op: 'logins' }],
  ]);

  background.chrome.ports[0].answer(answerWith('Shop'));
  await background.advance(1000);
  assert.deepEqual(background.chrome.ports.map((port) => port.posted), [
    [{ v: 2, origin: 'https://shop.example', op: 'logins' }],
    [{ v: 2, origin: 'https://other.example', op: 'logins' }],
  ]);
  assert.equal(background.chrome.badges[3], undefined, 'the answer for the page that was is not shown');
  background.chrome.ports[1].answer(answerWith('Other', 'Other too'));
  await background.advance(5000);
  assert.equal(background.chrome.ports.length, 2, 'nothing more was asked for');
  assert.equal(background.chrome.badges[3].text, '2');
});

test('a tab with a request in flight waits for its answer, however long, and asks again only if asked to', async () => {
  const background = watching();
  const times = timingRequests(background);
  background.refresh(3);
  for (let i = 0; i < 300; i++) {
    background.refresh(3);
    await background.advance(10);
  }
  assert.equal(times.length, 1, 'a request kpa is slow to answer is the only one');

  background.chrome.ports[0].answer(answerWith('Shop'));
  await background.advance(0);
  assert.equal(times.length, 2, 'the refreshes since then are one request, at once as the gap is over');
  background.chrome.ports[1].answer(answerWith('Shop'));
  await background.advance(60000);
  assert.equal(times.length, 2);
});

test('a tab\'s requests start at least 500 ms apart, however often a page makes its script ask', async () => {
  const background = watching();
  const times = timingRequests(background);
  for (let i = 0; i < 500; i++) {
    background.refresh(3);
    // Kpa answers at once, so only the gap holds the next request back.
    await background.advance(0);
    await answerAll(background, answerWith('Shop'));
    await background.advance(10);
  }
  // 5 s of asking every 10 ms: the first at once, then one every 500 ms.
  assert.ok(times.length <= 11, `${times.length} requests in 5 s`);
  assert.ok(times.length >= 9, `${times.length} requests in 5 s`);
  for (let i = 1; i < times.length; i++) {
    assert.ok(times[i] - times[i - 1] >= 500, `request ${i} came ${times[i] - times[i - 1]} ms after the one before`);
  }
  assert.equal(background.chrome.badges[3].text, '1');
});

test('a refresh asked for in the gap after an answer waits for the gap to end', async () => {
  const background = watching();
  background.refresh(3);
  await background.advance(0);
  await answerAll(background, answerWith('Shop'));
  assert.equal(background.chrome.ports.length, 1);

  await background.advance(100);
  background.refresh(3);
  await background.advance(399);
  assert.equal(background.chrome.ports.length, 1, '499 ms after the first');
  await background.advance(1);
  assert.equal(background.chrome.ports.length, 2, '500 ms after the first');
});

test('a refresh after a quiet gap runs at once', async () => {
  const background = watching();
  for (let i = 1; i <= 3; i++) {
    background.refresh(3);
    await background.advance(0);
    assert.equal(background.chrome.ports.length, i, `refresh ${i} starts at once`);
    await answerAll(background, answerWith('Shop'));
    await background.advance(500);
  }
});

test('tabs are throttled one by one: one tab\'s refreshes don\'t hold up another\'s', async () => {
  const background = watching({ 3: LOGIN_PAGE, 4: 'http://plain.example/' });
  for (let i = 0; i < 20; i++) {
    background.refresh(3);
    background.refresh(4);
    await background.advance(5);
  }
  assert.deepEqual(
    background.chrome.ports.map((port) => port.posted[0].origin).sort(),
    ['http://plain.example', 'https://shop.example'],
  );
});

test('a refresh that fails does not stop the next from running', async () => {
  const background = watching();
  background.chrome.runtime.connectNative = () => {
    throw new Error('Access to the specified native messaging host is forbidden.');
  };
  background.refresh(3);
  await background.advance(0);
  const opened = [];
  background.chrome.runtime.connectNative = (name) => {
    opened.push(name);
    return { onMessage: { addListener() {} }, onDisconnect: { addListener() {} }, postMessage() {}, disconnect() {} };
  };
  background.refresh(3);
  await background.advance(500);
  assert.deepEqual(opened, ['kpa']);
});

test('an unlock\'s refresh is coalesced with the others of its tab, and still runs', async () => {
  const background = watching();
  background.refresh(3);
  await background.advance(0);
  await answerAll(background, answerWith('Shop'));
  assert.equal(background.chrome.ports.length, 1);

  const answered = background.send({ type: 'unlock', tabId: 3, db: 'work' });
  await background.advance(0);
  background.chrome.ports[1].answer({ v: 2, ok: true });
  await answered;
  await background.advance(0);
  assert.equal(background.chrome.ports.length, 2, 'the refresh for the unlock waits for the gap');
  await background.advance(500);
  assert.deepEqual(background.chrome.ports.map((port) => port.posted[0].op), ['logins', 'unlock', 'logins']);
});
