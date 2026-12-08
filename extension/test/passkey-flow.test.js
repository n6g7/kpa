// The page script, the relay and the background together, in the contexts the
// browser gives them (a page's world, the extension's world beside it, the
// background), with the page's window between the first two, the relay's
// connection to the background, and a host that answers for kpa: what a page
// asking for a passkey gets, and what kpa is asked and told.

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const { test } = require('node:test');
const { EXTENSION_ID, frameSender, loadBackground, run, settle } = require('./helpers');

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

// A connection as the relay holds it, joined to the one the background is
// given.
function connection(background, sender) {
  const toBackground = background.connect(sender);
  const messageListeners = [];
  const disconnectListeners = [];
  const relaySide = {
    onMessage: { addListener: (fn) => messageListeners.push(fn) },
    onDisconnect: { addListener: (fn) => disconnectListeners.push(fn) },
    postMessage: (message) => toBackground.send(JSON.parse(JSON.stringify(message))),
    disconnect: () => toBackground.close(),
  };
  // What the background sends, and its closing the connection.
  const postMessage = toBackground.postMessage.bind(toBackground);
  toBackground.postMessage = (message) => {
    postMessage(message);
    messageListeners.forEach((fn) => fn(JSON.parse(JSON.stringify(message))));
  };
  const disconnect = toBackground.disconnect.bind(toBackground);
  toBackground.disconnect = () => {
    disconnect();
    disconnectListeners.forEach((fn) => fn(relaySide));
  };
  return relaySide;
}

// A page at `PAGE` with the extension's scripts in it and passkeys turned on.
async function load({ passkeysOn = true, focused = true } = {}) {
  const background = loadBackground({ 3: PAGE });
  background.chrome.granted = true;
  background.chrome.settings.badge = false;
  background.chrome.settings.passkeys = passkeysOn;

  const window = new EventTarget();
  window.isSecureContext = true;
  window.location = { origin: 'https://github.com' };
  window.origin = 'https://github.com';
  window.parent = window;
  window.setTimeout = setTimeout;
  window.clearTimeout = clearTimeout;
  const browser = { calls: [] };
  class CredentialsContainer {
    get() {
      browser.calls.push([...arguments]);
      return Promise.resolve('the browser\'s own');
    }
  }
  class PublicKeyCredential {}
  class AuthenticatorAssertionResponse {}
  window.PublicKeyCredential = PublicKeyCredential;
  window.AuthenticatorAssertionResponse = AuthenticatorAssertionResponse;
  const credentials = new CredentialsContainer();

  run('passkey-page.js', {
    window,
    navigator: { credentials },
    document: { hasFocus: () => focused },
    PublicKeyCredential,
    AuthenticatorAssertionResponse,
    AbortSignal,
    CustomEvent,
    DOMException,
    EventTarget,
  });

  const messageListeners = [];
  const chrome = {
    runtime: {
      id: EXTENSION_ID,
      connect: () => connection(background, frameSender(3, PAGE, 0, PAGE)),
      onMessage: {
        addListener: (fn) => messageListeners.push(fn),
        removeListener: (fn) => messageListeners.splice(messageListeners.indexOf(fn), 1),
      },
    },
  };
  vm.runInContext(
    fs.readFileSync(path.join(__dirname, '..', 'passkey-relay.js'), 'utf8'),
    vm.createContext({ window, chrome, CustomEvent, document: {} }),
  );
  return {
    background,
    browser,
    credentials,
    window,
    PublicKeyCredential,
    // The host's port of the request under way, which kpa answers on.
    kpa: () => background.chrome.ports.at(-1),
    stop: () => messageListeners.forEach((fn) => fn({ type: 'stop-passkeys' }, { id: EXTENSION_ID })),
  };
}

const options = (extra = {}) => ({
  publicKey: { challenge: new Uint8Array([1, 2, 3]), rpId: 'github.com', ...extra },
});

test('a page asks, kpa is asked for the page\'s origin and the page\'s words, and the assertion is what the page gets', async () => {
  const page = await load();
  const pending = page.credentials.get(options({ allowCredentials: [{ type: 'public-key', id: new Uint8Array([4, 5]) }] }));
  await settle();
  assert.deepEqual(page.kpa().posted, [{
    v: 3,
    op: 'passkey_sign_in',
    origin: 'https://github.com',
    top_origin: 'https://github.com',
    site: 'github.com',
    allow: ['BAU'],
    challenge: 'AQID',
  }]);
  page.kpa().answer(ASSERTION);
  const credential = await pending;
  assert.equal(credential instanceof page.PublicKeyCredential, true);
  assert.equal(credential.id, 'Y3JlZA');
  assert.equal(Buffer.from(credential.response.signature).toString(), 'sig');
  assert.equal(page.browser.calls.length, 0);
});

test('a deny is a NotAllowedError, and the browser is not asked', async () => {
  const page = await load();
  const pending = page.credentials.get(options());
  await settle();
  page.kpa().answer({ v: 3, ok: false, error: 'refused' });
  await assert.rejects(pending, { name: 'NotAllowedError' });
  assert.equal(page.browser.calls.length, 0);
});

test('a site kpa has no passkey for, or any other answer, is the browser\'s own `get`, with the page\'s options', async () => {
  for (const answer of [
    { v: 3, ok: false, error: 'not_found' },
    { v: 3, ok: false, error: 'site_mismatch' },
    { v: 3, ok: false, error: 'another_authenticator' },
    { v: 3, ok: false, error: 'version_mismatch' },
    { v: 3, ok: false, error: 'no_display' },
    { v: 3, ok: false, error: 'daemon_unreachable' },
  ]) {
    const page = await load();
    const asked = options();
    const pending = page.credentials.get(asked);
    await settle();
    page.kpa().answer(answer);
    assert.equal(await pending, 'the browser\'s own', answer.error);
    assert.equal(page.browser.calls[0][0], asked);
  }
});

test('no host to start is the browser\'s own `get`', async () => {
  const page = await load();
  const pending = page.credentials.get(options());
  await settle();
  page.kpa().exitReportedInLastError('Specified native messaging host not found.');
  assert.equal(await pending, 'the browser\'s own');
});

test('the page aborting ends the request with kpa: the host\'s connection closes', async () => {
  const page = await load();
  const controller = new AbortController();
  const pending = page.credentials.get({ ...options(), signal: controller.signal });
  await settle();
  const port = page.kpa();
  assert.equal(port.disconnected, false);
  controller.abort();
  await assert.rejects(pending, { name: 'AbortError' });
  await settle();
  assert.equal(port.disconnected, true);
  assert.equal(page.browser.calls.length, 0);
});

test('with passkeys off the page\'s request is the browser\'s, and kpa hears nothing', async () => {
  const page = await load({ passkeysOn: false });
  assert.equal(await page.credentials.get(options()), 'the browser\'s own');
  assert.equal(page.background.chrome.ports.length, 0);
});

test('a relay told to stop leaves its page\'s requests to the browser from then on', async () => {
  const page = await load();
  page.stop();
  assert.equal(await page.credentials.get(options()), 'the browser\'s own');
  assert.equal(page.background.chrome.ports.length, 0);
});

test('a request while another of the page is under way is the browser\'s, and the first goes on', async () => {
  const page = await load();
  const first = page.credentials.get(options());
  await settle();
  assert.equal(await page.credentials.get(options()), 'the browser\'s own');
  assert.equal(page.background.chrome.ports.length, 1);
  page.kpa().answer(ASSERTION);
  assert.equal((await first).id, 'Y3JlZA');
});

test('a request a half second after the last waits for the gap, and is then answered', async () => {
  const page = await load();
  const first = page.credentials.get(options());
  await settle();
  page.kpa().answer({ v: 3, ok: false, error: 'not_found' });
  await first;
  const second = page.credentials.get(options());
  await settle();
  assert.equal(page.background.chrome.ports.length, 1, 'held');
  await page.background.advance(500);
  assert.equal(page.background.chrome.ports.length, 2);
  page.kpa().answer(ASSERTION);
  assert.equal((await second).id, 'Y3JlZA');
});

test('a page that is navigated away from ends its request: the connection to kpa closes, and the tab can ask again', async () => {
  const page = await load();
  const pending = page.credentials.get(options());
  pending.catch(() => {});
  await settle();
  const port = page.kpa();
  assert.equal(port.disconnected, false);
  page.window.dispatchEvent(new Event('pagehide'));
  await assert.rejects(pending, { name: 'NotAllowedError' });
  await settle();
  assert.equal(port.disconnected, true, 'kpa\'s prompt ends');
  // The tab's place is free: what the next request of the tab waits for is the
  // half second since the first began.
  assert.equal(page.background.chrome.ports.length, 1);
  await page.background.advance(500);
  const again = page.credentials.get(options());
  await settle();
  assert.equal(page.background.chrome.ports.length, 2, 'asked again');
  page.kpa().answer(ASSERTION);
  assert.equal((await again).id, 'Y3JlZA');
});

test('a request with the legacy appid goes to kpa, and the credential says the site\'s id was used', async () => {
  const page = await load();
  const pending = page.credentials.get(options({ extensions: { appid: 'https://github.com/app-id.json' } }));
  await settle();
  assert.equal(page.background.chrome.ports.length, 1);
  assert.equal(JSON.stringify(page.kpa().posted).includes('app-id'), false);
  page.kpa().answer(ASSERTION);
  const credential = await pending;
  assert.deepEqual(JSON.parse(JSON.stringify(credential.getClientExtensionResults())), { appid: false });
});

test('a request for an extension kpa has no output for is the browser\'s, and kpa hears nothing', async () => {
  const page = await load();
  assert.equal(await page.credentials.get(options({ extensions: { prf: { eval: { first: new Uint8Array(32) } } } })), 'the browser\'s own');
  assert.equal(page.background.chrome.ports.length, 0);
});
