// The background's side of signing in with passkeys: which content scripts it
// registers and when (while the passkeys setting is on and the permission is
// held), who may ask it to sign a page in, what it asks kpa and from what, and
// how often.

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { test } = require('node:test');
const {
  EXTENSION_ID, POPUP_SENDER, contentScriptSender, frameSender, loadBackground, settle,
} = require('./helpers');

const SITES = JSON.parse(fs.readFileSync(path.join(__dirname, '..', 'manifest.json'), 'utf8')).optional_host_permissions;
const PAGE = 'https://github.com/login';
const ASSERTION = {
  v: 3,
  ok: true,
  credential_id: 'Y3JlZA',
  client_data: 'e30',
  authenticator_data: 'AAEC',
  signature: 'c2ln',
  user_handle: 'dXNlcg',
};
const SIGN_IN = { challenge: 'AQID', allow: [] };

// A background whose user has turned passkeys on, and the badge off, and allowed
// the extension to look at every page, with tab 3 showing `PAGE`.
function passkeys(tabs = { 3: PAGE }) {
  const background = loadBackground(tabs);
  background.chrome.granted = true;
  background.chrome.settings.badge = false;
  background.chrome.settings.passkeys = true;
  return background;
}

const mainFrame = (tabId = 3, url = PAGE) => contentScriptSender(tabId, url);

// The relay of `sender` sends `message`, and the background gets to answer it.
async function relayAsks(background, sender, message = SIGN_IN) {
  const relay = background.connect(sender);
  relay.send(message);
  await settle();
  return relay;
}

const registeredIds = (background) => background.chrome.registered.map((script) => script.id).sort();

test('passkeys on with the permission held: the page script and its relay are registered, in every frame, before the page\'s own scripts', async () => {
  for (const event of ['onInstalled', 'onStartup']) {
    const background = passkeys();
    background.chrome.runtime[event].fire({ reason: 'update' });
    await settle();
    assert.deepEqual(background.chrome.registered, [
      {
        id: 'kpa-passkey-page',
        js: ['passkey-page.js'],
        world: 'MAIN',
        matches: ['https://*/*', 'http://localhost/*', 'http://*.localhost/*'],
        allFrames: true,
        runAt: 'document_start',
      },
      {
        id: 'kpa-passkey-relay',
        js: ['passkey-relay.js'],
        world: 'ISOLATED',
        matches: ['https://*/*', 'http://localhost/*', 'http://*.localhost/*'],
        allFrames: true,
        runAt: 'document_start',
      },
    ], event);
  }
});

test('the files it registers are the extension\'s own', async () => {
  const background = passkeys();
  background.chrome.runtime.onInstalled.fire({ reason: 'install' });
  await settle();
  for (const { js } of background.chrome.registered) {
    for (const file of js) {
      assert.ok(fs.existsSync(path.join(__dirname, '..', file)), file);
    }
  }
});

test('the pages it matches are within the hosts the user is asked for', async () => {
  const background = passkeys();
  background.chrome.runtime.onInstalled.fire({ reason: 'install' });
  await settle();
  // Each pattern is `https` or the `http` of `localhost` names, which the
  // manifest's `http://*/*` covers.
  for (const { matches } of background.chrome.registered) {
    for (const pattern of matches) {
      assert.ok(SITES.some((site) => site.startsWith(pattern.split(':')[0])), pattern);
    }
  }
});

test('they are not injected into the pages already open: the page script has to come before the page\'s own', async () => {
  const background = passkeys({ 3: PAGE, 4: 'https://other.example/' });
  background.chrome.runtime.onInstalled.fire({ reason: 'install' });
  await settle();
  assert.equal(background.chrome.registered.length, 2);
  assert.deepEqual(background.chrome.injections, []);
  assert.deepEqual(background.chrome.toTabs, []);
});

test('with no setting stored, or with passkeys off, nothing of them is registered or sent', async () => {
  for (const stored of [undefined, false, null, 1, 'true']) {
    const background = loadBackground({ 3: PAGE });
    background.chrome.granted = true;
    if (stored !== undefined) {
      background.chrome.settings.passkeys = stored;
    }
    background.chrome.runtime.onStartup.fire();
    await settle();
    assert.deepEqual(registeredIds(background).filter((id) => id.startsWith('kpa-passkey')), [], String(stored));
    assert.deepEqual(background.chrome.toTabs, [], String(stored));
  }
});

test('with the setting on and no permission, nothing is registered', async () => {
  const background = loadBackground({ 3: PAGE });
  background.chrome.settings.passkeys = true;
  background.chrome.runtime.onInstalled.fire({ reason: 'install' });
  background.chrome.runtime.onStartup.fire();
  await settle();
  assert.deepEqual(background.chrome.registered, []);
});

test('the scripts are registered once, however often the browser says so', async () => {
  const background = passkeys();
  background.chrome.runtime.onInstalled.fire({ reason: 'update' });
  background.chrome.runtime.onStartup.fire();
  await background.grant();
  assert.deepEqual(registeredIds(background), ['kpa-passkey-page', 'kpa-passkey-relay']);
});

test('the badge alone registers its own script and none of passkeys\', and passkeys alone the reverse', async () => {
  const badge = loadBackground({ 3: PAGE });
  badge.chrome.granted = true;
  badge.chrome.settings.badge = true;
  badge.chrome.runtime.onStartup.fire();
  await settle();
  assert.deepEqual(registeredIds(badge), ['kpa-watch']);

  const alone = passkeys();
  alone.chrome.settings.badge = false;
  alone.chrome.runtime.onStartup.fire();
  await settle();
  assert.deepEqual(registeredIds(alone), ['kpa-passkey-page', 'kpa-passkey-relay']);
});

test('an install that holds the permission and never stored a setting has its badge and no passkeys', async () => {
  const background = loadBackground({ 3: PAGE });
  background.chrome.granted = true;
  background.chrome.runtime.onInstalled.fire({ reason: 'update' });
  await settle();
  assert.deepEqual(registeredIds(background), ['kpa-watch']);
});

test('both switches turned on in either order: each starts with its setting and the permission, and not before', async () => {
  for (const order of [['badge', 'passkeys'], ['passkeys', 'badge']]) {
    const background = loadBackground({ 3: PAGE });
    // As the settings page does: both settings, as it shows them, then the
    // request, which the browser's prompt holds until the user answers.
    await background.chrome.storage.local.set({ [order[0]]: true, [order[1]]: false });
    await settle();
    assert.deepEqual(registeredIds(background), [], 'the permission is not granted yet');
    await background.grant();
    assert.deepEqual(registeredIds(background), order[0] === 'badge'
      ? ['kpa-watch']
      : ['kpa-passkey-page', 'kpa-passkey-relay'], order.join(', '));
    // The second click: the permission is held, so nothing is asked, and the
    // setting alone brings its feature up.
    await background.chrome.storage.local.set({ [order[0]]: true, [order[1]]: true });
    await settle();
    assert.deepEqual(registeredIds(background), ['kpa-passkey-page', 'kpa-passkey-relay', 'kpa-watch'], order.join(', '));
  }
});

test('a request the user declines, and the settings put back, never starts passkeys', async () => {
  const background = loadBackground({ 3: PAGE });
  await background.setPasskeys(true);
  await background.setPasskeys(false);
  assert.deepEqual(background.chrome.registered, []);
  assert.deepEqual(background.chrome.toTabs, []);
});

test('turning passkeys off with the permission held unregisters them and tells every relay to stop, and leaves the badge', async () => {
  const background = loadBackground({ 3: PAGE, 4: 'https://other.example/', 5: 'chrome://settings/' });
  background.chrome.settings.badge = true;
  await background.grant();
  await background.setPasskeys(true);
  assert.deepEqual(registeredIds(background), ['kpa-passkey-page', 'kpa-passkey-relay', 'kpa-watch']);
  background.chrome.toTabs.length = 0;
  await background.chrome.storage.local.set({ passkeys: false });
  await settle();
  assert.equal(background.chrome.granted, true);
  assert.deepEqual(registeredIds(background), ['kpa-watch']);
  assert.deepEqual(background.chrome.toTabs.map(([tabId, message]) => [tabId, message]), [
    [3, { type: 'stop-passkeys' }],
    [4, { type: 'stop-passkeys' }],
    [5, { type: 'stop-passkeys' }],
  ]);
});

test('turning the badge off leaves passkeys registered, and its stop is not theirs', async () => {
  const background = loadBackground({ 3: PAGE });
  background.chrome.settings.passkeys = true;
  await background.grant();
  assert.deepEqual(registeredIds(background), ['kpa-passkey-page', 'kpa-passkey-relay', 'kpa-watch']);
  background.chrome.toTabs.length = 0;
  await background.setBadge(false);
  assert.deepEqual(registeredIds(background), ['kpa-passkey-page', 'kpa-passkey-relay']);
  assert.deepEqual(background.chrome.toTabs.map(([, message]) => message), [{ type: 'stop' }]);
});

test('the permission taken back stops both, and allowing it again starts what the settings say', async () => {
  const background = loadBackground({ 3: PAGE, 4: 'https://other.example/' });
  background.chrome.settings.badge = true;
  background.chrome.settings.passkeys = true;
  await background.grant();
  assert.equal(background.chrome.registered.length, 3);
  background.chrome.toTabs.length = 0;
  await background.revoke();
  assert.deepEqual(background.chrome.registered, []);
  assert.deepEqual(
    background.chrome.toTabs.map(([tabId, message]) => [tabId, message.type]).sort(),
    [[3, 'stop'], [3, 'stop-passkeys'], [4, 'stop'], [4, 'stop-passkeys']],
  );
  assert.deepEqual(background.chrome.settings, { badge: true, passkeys: true }, 'the settings are the user\'s, and stay');
  await background.grant();
  assert.equal(background.chrome.registered.length, 3);
});

test('a grant in the browser\'s settings starts passkeys only if their setting is on', async () => {
  for (const [setting, starts] of [[undefined, false], [true, true], [false, false]]) {
    const background = loadBackground({ 3: PAGE });
    if (setting !== undefined) {
      background.chrome.settings.passkeys = setting;
    }
    background.chrome.settings.badge = false;
    await background.grant();
    assert.equal(background.chrome.registered.length, starts ? 2 : 0, `setting ${setting}`);
  }
});

test('one that fails to register doesn\'t stop the other from starting', async () => {
  const background = passkeys();
  background.chrome.settings.badge = true;
  const { registerContentScripts } = background.chrome.scripting;
  background.chrome.scripting.registerContentScripts = async (scripts) => {
    if (scripts.some((script) => script.id === 'kpa-watch')) {
      throw new Error('could not register');
    }
    return registerContentScripts(scripts);
  };
  background.chrome.runtime.onStartup.fire();
  await settle();
  assert.deepEqual(registeredIds(background), ['kpa-passkey-page', 'kpa-passkey-relay']);
});

test('a relay\'s sign-in asks kpa on the host, for the frame\'s origin and the tab\'s, and the answer goes back to the relay', async () => {
  const background = passkeys();
  const relay = await relayAsks(background, mainFrame(), { ...SIGN_IN, allow: ['aWQx', 'aWQy'], rpId: 'github.com' });
  assert.equal(background.chrome.ports.length, 1);
  const [port] = background.chrome.ports;
  assert.equal(port.name, 'kpa');
  assert.deepEqual(port.posted, [{
    v: 3,
    op: 'passkey_sign_in',
    origin: 'https://github.com',
    top_origin: 'https://github.com',
    site: 'github.com',
    allow: ['aWQx', 'aWQy'],
    challenge: 'AQID',
  }]);
  assert.deepEqual(relay.answers, []);
  port.answer(ASSERTION);
  await settle();
  assert.deepEqual(relay.answers, [ASSERTION]);
});

test('a page that waits is told to kpa as one, and a request without `waiting` says nothing of it', async () => {
  const waiting = passkeys();
  const relay = await relayAsks(waiting, mainFrame(), { ...SIGN_IN, waiting: true });
  assert.deepEqual(waiting.chrome.ports[0].posted, [{
    v: 3,
    op: 'passkey_sign_in',
    origin: 'https://github.com',
    top_origin: 'https://github.com',
    site: 'github.com',
    allow: [],
    challenge: 'AQID',
    waiting: true,
  }]);
  // What kpa answers goes back to the relay as it is: the relay is what tells
  // the page nothing of it.
  waiting.chrome.ports[0].answer({ v: 3, ok: false, error: 'not_found' });
  await settle();
  assert.deepEqual(relay.answers, [{ v: 3, ok: false, error: 'not_found' }]);

  const button = passkeys();
  await relayAsks(button, mainFrame(), SIGN_IN);
  assert.equal('waiting' in button.chrome.ports[0].posted[0], false);
});

test('a page that waits has the tab\'s place as any request does: a second is answered `busy`', async () => {
  const background = passkeys();
  await relayAsks(background, mainFrame(), { ...SIGN_IN, waiting: true });
  const second = await relayAsks(background, mainFrame(), SIGN_IN);
  assert.deepEqual(second.answers, [{ v: 3, ok: false, error: 'busy' }]);
  assert.equal(background.chrome.ports.length, 1);
});

test('the site\'s id goes exactly as the page wrote it: never normalised', async () => {
  const sites = ['GitHub.com', 'github.com.', 'gist.github.com', 'github.com:443', ' github.com', 'xn--bcher-kva.example', ''];
  for (const rpId of sites) {
    const background = passkeys();
    await relayAsks(background, mainFrame(), { ...SIGN_IN, rpId });
    assert.equal(background.chrome.ports.length, 1, JSON.stringify(rpId));
    assert.equal(background.chrome.ports[0].posted[0].site, rpId);
  }
});

test('a page that names no site\'s id is signing in for its own host, as the browser writes it', async () => {
  const tabs = {
    1: 'https://github.com/login',
    2: 'https://gist.github.com:8443/a',
    3: 'http://shop.localhost:3000/',
    4: 'https://bücher.example/',
  };
  const sites = [];
  for (const tabId of [1, 2, 3, 4]) {
    const background = passkeys(tabs);
    await relayAsks(background, mainFrame(tabId, tabs[tabId]));
    sites.push(background.chrome.ports[0].posted[0].site);
  }
  assert.deepEqual(sites, ['github.com', 'gist.github.com', 'shop.localhost', 'xn--bcher-kva.example']);
});

test('the origins come from the browser, not from the message', async () => {
  const background = passkeys();
  await relayAsks(background, mainFrame(), {
    ...SIGN_IN,
    origin: 'https://evil.example',
    top_origin: 'https://evil.example',
    op: 'fill',
    v: 9,
    rpId: 'github.com',
  });
  const [{ posted }] = background.chrome.ports;
  assert.deepEqual(Object.keys(posted[0]).sort(), ['allow', 'challenge', 'op', 'origin', 'site', 'top_origin', 'v']);
  assert.equal(posted[0].op, 'passkey_sign_in');
  assert.equal(posted[0].origin, 'https://github.com');
  assert.equal(posted[0].top_origin, 'https://github.com');
});

test('the tab\'s page is read from the browser when the request comes: a tab that moved on is asked for its new page', async () => {
  const tabs = { 3: 'https://github.com/login' };
  const background = passkeys(tabs);
  tabs[3] = 'https://example.org/';
  await relayAsks(background, contentScriptSender(3, 'https://github.com/login'));
  // The frame is of one origin and the tab of another: kpa is not asked.
  assert.equal(background.chrome.ports.length, 0);
});

test('a frame of another origin than the tab\'s is answered `site_mismatch`, as kpa would, and kpa is not asked', async () => {
  const background = passkeys();
  const relay = await relayAsks(background, frameSender(3, PAGE, 7, 'https://auth.example/frame'));
  assert.equal(background.chrome.ports.length, 0);
  assert.deepEqual(relay.answers, [{ v: 3, ok: false, error: 'site_mismatch' }]);
  // The same scheme and host on another port, and another scheme, are others.
  for (const url of ['https://github.com:8443/x', 'http://github.com/x', 'https://gist.github.com/x']) {
    const other = await relayAsks(background, frameSender(3, PAGE, 7, url));
    assert.deepEqual(other.answers, [{ v: 3, ok: false, error: 'site_mismatch' }], url);
  }
  assert.equal(background.chrome.ports.length, 0);
});

test('a frame of the tab\'s own origin is served, and kpa is told its origin', async () => {
  const background = passkeys();
  await relayAsks(background, frameSender(3, PAGE, 7, 'https://github.com/embedded/frame?x=1#y'));
  assert.equal(background.chrome.ports.length, 1);
  assert.equal(background.chrome.ports[0].posted[0].origin, 'https://github.com');
  assert.equal(background.chrome.ports[0].posted[0].top_origin, 'https://github.com');
});

test('a page that isn\'t http or https is answered `unsupported_page`, with kpa not asked', async () => {
  const background = passkeys({ 3: 'file:///tmp/a.html', 4: 'about:blank', 5: undefined });
  for (const tabId of [3, 4, 5]) {
    const relay = await relayAsks(background, frameSender(tabId, 'https://github.com/login', 0, 'https://github.com/login'));
    assert.deepEqual(relay.answers, [{ v: 3, ok: false, error: 'unsupported_page' }], `tab ${tabId}`);
  }
  assert.equal(background.chrome.ports.length, 0);
});

test('only a relay may ask: a connection that isn\'t one is closed, and kpa is not asked', async () => {
  const background = passkeys();
  const senders = {
    'a name that isn\'t the relay\'s': [mainFrame(), 'other'],
    'another extension': [{ ...mainFrame(), id: 'someone-else' }, 'passkey'],
    'the extension\'s popup, which has no tab': [{ id: EXTENSION_ID, url: POPUP_SENDER.url }, 'passkey'],
    'a frame with no id': [{ ...mainFrame(), frameId: undefined }, 'passkey'],
    'a page of the extension in a tab': [
      frameSender(3, PAGE, 0, `chrome-extension://${EXTENSION_ID}/options.html`),
      'passkey',
    ],
    'a sender with no URL': [{ ...mainFrame(), url: undefined }, 'passkey'],
    'a frame that isn\'t of an http or https URL': [frameSender(3, PAGE, 4, 'data:text/html,hi'), 'passkey'],
  };
  for (const [what, [sender, name]] of Object.entries(senders)) {
    const relay = background.connect(sender, name);
    relay.send(SIGN_IN);
    await settle();
    assert.equal(relay.disconnected, true, what);
    assert.deepEqual(relay.answers, [], what);
  }
  assert.equal(background.chrome.ports.length, 0);
});

test('a request that comes while passkeys are off is dropped with no answer, whatever else is on', async () => {
  const background = loadBackground({ 3: PAGE });
  background.chrome.granted = true;
  background.chrome.settings.badge = true;
  const relay = await relayAsks(background, mainFrame());
  assert.equal(relay.disconnected, true);
  assert.deepEqual(relay.answers, []);
  assert.equal(background.chrome.ports.length, 0);

  // On, then off again, and the permission taken back.
  await background.setPasskeys(true);
  await background.setPasskeys(false);
  assert.equal((await relayAsks(background, mainFrame())).disconnected, true);
  await background.setPasskeys(true);
  await background.revoke();
  assert.equal((await relayAsks(background, mainFrame())).disconnected, true);
  assert.equal(background.chrome.ports.length, 0);
});

test('a message that isn\'t a sign-in in its form is answered `malformed_request`, and kpa is not asked', async () => {
  const messages = [
    undefined,
    null,
    'sign-in',
    {},
    { type: 'logins', tabId: 3 },
    { type: 'sign-in' },
    { type: 'sign-in', challenge: 1, allow: [] },
    { type: 'sign-in', challenge: 'AQID' },
    { type: 'sign-in', challenge: 'AQID', allow: 'x' },
    { type: 'sign-in', challenge: 'AQID', allow: [1] },
    { type: 'sign-in', challenge: 'AQID', allow: [], rpId: 7 },
    { challenge: 'AQID', allow: [], waiting: false },
    { challenge: 'AQID', allow: [], waiting: 'true' },
    { challenge: 'AQID', allow: [], waiting: null },
    { challenge: 'AQID', allow: [], waiting: 1 },
  ];
  for (const message of messages) {
    const background = passkeys();
    const relay = background.connect(mainFrame());
    relay.send(message);
    await settle();
    assert.deepEqual(relay.answers, [{ v: 3, ok: false, error: 'malformed_request' }], JSON.stringify(message));
    assert.equal(background.chrome.ports.length, 0);
  }
});

test('a connection carries one request: what comes after it is ignored', async () => {
  const background = passkeys();
  const relay = await relayAsks(background, mainFrame());
  relay.send({ ...SIGN_IN, challenge: 'BAUG' });
  await settle();
  assert.equal(background.chrome.ports.length, 1);
});

test('the popup\'s channel takes no sign-in, and a relay\'s message sent that way is no sign-in either', async () => {
  const background = passkeys();
  for (const message of [SIGN_IN, { ...SIGN_IN, waiting: true }]) {
    const reply = await background.send({ ...message, tabId: 3 });
    assert.deepEqual(reply, { v: 3, ok: false, error: 'malformed_request' });
    const { kept, answered } = background.refused(message, mainFrame());
    assert.equal(kept, false);
    assert.equal(answered, false);
  }
  assert.equal(background.chrome.ports.length, 0);
});

test('kpa\'s errors go back to the relay as they are, and the extension\'s own: no host', async () => {
  for (const answer of [
    { v: 3, ok: false, error: 'not_found' },
    { v: 3, ok: false, error: 'refused' },
    { v: 3, ok: false, error: 'version_mismatch' },
    { v: 3, ok: false, error: 'daemon_unreachable' },
  ]) {
    const background = passkeys();
    const relay = await relayAsks(background, mainFrame());
    background.chrome.ports[0].answer(answer);
    await settle();
    assert.deepEqual(relay.answers, [answer]);
  }
  const background = passkeys();
  const relay = await relayAsks(background, mainFrame());
  background.chrome.ports[0].exitReportedInLastError('Specified native messaging host not found.');
  await settle();
  assert.deepEqual(relay.answers, [{
    v: 3, ok: false, error: 'host_unavailable', detail: 'Specified native messaging host not found.',
  }]);
});

test('the relay going ends the request: the native connection closes, and nothing is sent back', async () => {
  const background = passkeys();
  const relay = await relayAsks(background, mainFrame());
  const [port] = background.chrome.ports;
  assert.equal(port.disconnected, false);
  relay.close();
  await settle();
  assert.equal(port.disconnected, true);
  // A late answer finds no one to take it.
  port.answer(ASSERTION);
  await settle();
  assert.deepEqual(relay.answers, []);
});

test('the connection to kpa closes once it has answered', async () => {
  const background = passkeys();
  await relayAsks(background, mainFrame());
  background.chrome.ports[0].answer(ASSERTION);
  await settle();
  assert.equal(background.chrome.ports[0].disconnected, true);
});

test('a tab has one request at kpa at a time: another is answered `busy` at once, and the first is not disturbed', async () => {
  const background = passkeys({ 3: PAGE, 4: PAGE });
  const first = await relayAsks(background, mainFrame());
  const second = await relayAsks(background, mainFrame());
  assert.deepEqual(second.answers, [{ v: 3, ok: false, error: 'busy' }]);
  assert.equal(background.chrome.ports.length, 1);
  // A frame of the tab counts as the tab.
  const frame = await relayAsks(background, frameSender(3, PAGE, 9, PAGE));
  assert.deepEqual(frame.answers, [{ v: 3, ok: false, error: 'busy' }]);
  // Another tab has its own.
  await relayAsks(background, mainFrame(4));
  assert.equal(background.chrome.ports.length, 2);
  background.chrome.ports[0].answer(ASSERTION);
  await settle();
  assert.deepEqual(first.answers, [ASSERTION]);
});

test('a request whose connection closed makes room for the tab\'s next', async () => {
  const background = passkeys();
  const first = await relayAsks(background, mainFrame());
  first.close();
  await settle();
  await background.advance(500);
  await relayAsks(background, mainFrame());
  assert.equal(background.chrome.ports.length, 2);
});

test('a request that comes soon after the tab\'s last began is held until half a second after it began', async () => {
  const background = passkeys();
  const first = await relayAsks(background, mainFrame());
  background.chrome.ports[0].answer({ v: 3, ok: false, error: 'not_found' });
  await settle();
  assert.deepEqual(first.answers, [{ v: 3, ok: false, error: 'not_found' }]);

  await background.advance(200);
  const second = await relayAsks(background, mainFrame());
  assert.equal(background.chrome.ports.length, 1, 'held: the host is not started');
  assert.deepEqual(second.answers, []);

  // Another that comes while it is held is answered at once.
  const third = await relayAsks(background, mainFrame());
  assert.deepEqual(third.answers, [{ v: 3, ok: false, error: 'busy' }]);

  await background.advance(299);
  assert.equal(background.chrome.ports.length, 1);
  await background.advance(1);
  assert.equal(background.chrome.ports.length, 2, 'started 500 ms after the first began');
  background.chrome.ports[1].answer(ASSERTION);
  await settle();
  assert.deepEqual(second.answers, [ASSERTION]);
});

test('a request that comes half a second after the last began is started at once', async () => {
  const background = passkeys();
  await relayAsks(background, mainFrame());
  background.chrome.ports[0].answer({ v: 3, ok: false, error: 'not_found' });
  await settle();
  await background.advance(500);
  await relayAsks(background, mainFrame());
  assert.equal(background.chrome.ports.length, 2);
});

test('the gap runs from when a request began, not from when it ended', async () => {
  const background = passkeys();
  await relayAsks(background, mainFrame());
  await background.advance(30_000);
  background.chrome.ports[0].answer({ v: 3, ok: false, error: 'refused' });
  await settle();
  await relayAsks(background, mainFrame());
  assert.equal(background.chrome.ports.length, 2, 'a prompt that took half a minute leaves no gap to wait');
});

test('the relay going while its request is held starts nothing, and frees the tab', async () => {
  const background = passkeys();
  await relayAsks(background, mainFrame());
  background.chrome.ports[0].answer({ v: 3, ok: false, error: 'not_found' });
  await settle();
  await background.advance(100);
  const held = await relayAsks(background, mainFrame());
  held.close();
  await settle();
  await background.advance(400);
  assert.equal(background.chrome.ports.length, 1, 'the held request is not started');
  // The tab is free again, and the gap is the first request's.
  await relayAsks(background, mainFrame());
  assert.equal(background.chrome.ports.length, 2);
});

test('two tabs\' requests don\'t hold each other', async () => {
  const background = passkeys({ 3: PAGE, 4: PAGE });
  await relayAsks(background, mainFrame(3));
  await relayAsks(background, mainFrame(4));
  assert.equal(background.chrome.ports.length, 2);
  background.chrome.ports[0].answer({ v: 3, ok: false, error: 'not_found' });
  background.chrome.ports[1].answer({ v: 3, ok: false, error: 'not_found' });
  await settle();
  await relayAsks(background, mainFrame(3));
  await relayAsks(background, mainFrame(4));
  await background.advance(500);
  assert.equal(background.chrome.ports.length, 4);
});

test('a page that asks as fast as it can makes kpa hear from the tab twice a second at most', async () => {
  const background = passkeys();
  const relays = [];
  for (let step = 0; step < 400; step++) {
    relays.push(await relayAsks(background, mainFrame()));
    for (const port of background.chrome.ports.filter((each) => !each.disconnected)) {
      port.answer({ v: 3, ok: false, error: 'not_found' });
    }
    await background.advance(10);
  }
  // Four seconds of asking.
  assert.ok(background.chrome.ports.length <= 2 * 4 + 1, `${background.chrome.ports.length} requests`);
  assert.ok(background.chrome.ports.length >= 6, `${background.chrome.ports.length} requests`);
});

test('the gap and the places of tabs that are gone aren\'t kept for ever', async () => {
  const background = passkeys({ 3: PAGE });
  await relayAsks(background, mainFrame());
  background.chrome.ports[0].answer({ v: 3, ok: false, error: 'not_found' });
  await settle();
  // Long after, a request is not held for the old one's gap.
  await background.advance(60_000);
  await relayAsks(background, mainFrame());
  assert.equal(background.chrome.ports.length, 2);
});

test('the content script\'s refresh and the popup\'s messages are as they were', async () => {
  const background = passkeys();
  background.chrome.settings.badge = false;
  const refreshed = background.refused({ type: 'refresh-badge' }, mainFrame());
  assert.equal(refreshed.kept, false);
  const reply = background.send({ type: 'logins', tabId: 3 });
  await settle();
  background.chrome.ports[0].answer({ v: 3, ok: true, logins: [], locked: [] });
  assert.equal((await reply).ok, true);
});

test('a request that comes while the tab has one is answered `busy` before anything is asked of the browser', async () => {
  const background = passkeys();
  const asked = { permissions: 0, tabs: 0 };
  const { contains } = background.chrome.permissions;
  background.chrome.permissions.contains = (...args) => {
    asked.permissions += 1;
    return contains(...args);
  };
  const { get } = background.chrome.tabs;
  background.chrome.tabs.get = (...args) => {
    asked.tabs += 1;
    return get(...args);
  };
  // All at once: the first has not been answered by anything when the rest come.
  const relays = Array.from({ length: 30 }, () => {
    const relay = background.connect(mainFrame());
    relay.send(SIGN_IN);
    return relay;
  });
  await settle();
  assert.deepEqual(asked, { permissions: 1, tabs: 1 });
  assert.deepEqual(relays.slice(1).map((relay) => relay.answers), Array(29).fill([{ v: 3, ok: false, error: 'busy' }]));
  assert.equal(background.chrome.ports.length, 1);
});

test('a message that isn\'t in a sign-in\'s form is refused before the tab\'s place is taken', async () => {
  const background = passkeys();
  const bad = background.connect(mainFrame());
  bad.send({ challenge: 1 });
  const good = await relayAsks(background, mainFrame());
  assert.deepEqual(bad.answers, [{ v: 3, ok: false, error: 'malformed_request' }]);
  assert.deepEqual(good.answers, []);
  assert.equal(background.chrome.ports.length, 1);
});

test('the place is given back when passkeys turn out to be off, or the page not one kpa serves', async () => {
  const background = passkeys({ 3: 'file:///a.html' });
  const first = await relayAsks(background, mainFrame(3, 'https://github.com/'));
  assert.deepEqual(first.answers, [{ v: 3, ok: false, error: 'unsupported_page' }]);
  background.chrome.tabs.get = async () => ({ id: 3, url: PAGE });
  await relayAsks(background, mainFrame());
  assert.equal(background.chrome.ports.length, 1, 'the tab isn\'t left busy');
});

test('only a change of passkeys\' setting in the local storage brings their scripts in line', async () => {
  const background = passkeys();
  let asked = 0;
  const { contains } = background.chrome.permissions;
  background.chrome.permissions.contains = (...args) => {
    asked += 1;
    return contains(...args);
  };
  const { onChanged } = background.chrome.storage;
  onChanged.fire({ passkeys: { newValue: false } }, 'session');
  onChanged.fire({ other: { newValue: true } }, 'local');
  onChanged.fire({ passkeys: { newValue: false } }, 'sync');
  await settle();
  assert.equal(asked, 0);
  assert.deepEqual(background.chrome.registered, []);
  onChanged.fire({ passkeys: { newValue: true } }, 'local');
  await settle();
  assert.equal(asked, 1);
  assert.deepEqual(registeredIds(background), ['kpa-passkey-page', 'kpa-passkey-relay']);
});

test('a setting turned off and a permission granted close together end as the last of them', async () => {
  const background = loadBackground({ 3: PAGE });
  background.chrome.settings.badge = false;
  let release;
  const late = new Promise((resolve) => { release = resolve; }).then(() => ({ passkeys: true }));
  const { get } = background.chrome.storage.local;
  background.chrome.storage.local.get = (key) => (key === 'passkeys' && release ? late : get(key));
  background.chrome.granted = true;
  background.chrome.permissions.onAdded.fire({ origins: SITES });
  await settle();
  background.chrome.settings.passkeys = false;
  background.chrome.storage.onChanged.fire({ passkeys: { newValue: false } }, 'local');
  release();
  release = null;
  await settle();
  assert.deepEqual(registeredIds(background), []);
});
