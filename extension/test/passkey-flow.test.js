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
// given. What the relay posts reaches the background as a task of its own, as
// it does in a browser, so that what the background does with the close of an
// earlier connection is done by then.
function connection(background, sender) {
  const toBackground = background.connect(sender);
  const messageListeners = [];
  const disconnectListeners = [];
  const relaySide = {
    onMessage: { addListener: (fn) => messageListeners.push(fn) },
    onDisconnect: { addListener: (fn) => disconnectListeners.push(fn) },
    postMessage: (message) => setImmediate(() => toBackground.send(JSON.parse(JSON.stringify(message)))),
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
// `visible` and `focused` are what the document says of itself, which
// `bringToFront` changes as a browser does when the user comes back to the tab.
// `engine` is what the browser does with a second conditional `get` while one is
// pending: `firefox` aborts the first, in the call, as Firefox does; `chromium`
// refuses the second with an `OperationError`, at once, and `late` after
// `LATE_MS`, as Chromium has taken longer than a task to; any other lets both
// wait, which no browser does.
async function load({
  passkeysOn = true, focused = true, visible = true, engine = 'both-wait',
} = {}) {
  const background = loadBackground({ 3: PAGE });
  background.chrome.granted = true;
  background.chrome.settings.badge = false;
  background.chrome.settings.passkeys = passkeysOn;

  const window = new EventTarget();
  window.isSecureContext = true;
  window.location = { origin: 'https://github.com' };
  window.origin = 'https://github.com';
  window.parent = window;
  // A timer of no delay is a task of its own, which a `settle` passes.
  window.setTimeout = (fn, ms, ...rest) => (ms === 0 ? setImmediate(fn) : setTimeout(fn, ms, ...rest));
  window.clearTimeout = (timer) => (timer && timer.constructor.name === 'Immediate' ? clearImmediate(timer) : clearTimeout(timer));
  // The listeners of `focus` and `visibilitychange`, called with events the
  // browser sends: a script can't make one.
  const front = { visible, focused };
  const listening = { focus: [], visibilitychange: [] };
  const { addEventListener, removeEventListener } = window;
  window.addEventListener = (type, fn, ...rest) => {
    if (type === 'focus') {
      listening.focus.push(fn);
    }
    return addEventListener.call(window, type, fn, ...rest);
  };
  window.removeEventListener = (type, fn, ...rest) => {
    if (type === 'focus') {
      listening.focus = listening.focus.filter((each) => each !== fn);
    }
    return removeEventListener.call(window, type, fn, ...rest);
  };
  const relayDocument = {
    get visibilityState() { return front.visible ? 'visible' : 'hidden'; },
    hasFocus: () => front.focused,
    addEventListener: (type, fn) => listening[type].push(fn),
    removeEventListener: (type, fn) => { listening[type] = listening[type].filter((each) => each !== fn); },
  };
  // The browser's own `get`: a request that waits stays up until it is ended
  // through the signal it was given, as the browsers' do.
  const browser = { calls: [], signals: [] };
  let pending = null;
  class CredentialsContainer {
    get(request) {
      browser.calls.push([...arguments]);
      if (request && request.mediation === 'conditional') {
        const refused = () => new DOMException('A request is already pending.', 'OperationError');
        if (pending !== null && engine === 'chromium') {
          return Promise.reject(refused());
        }
        if (pending !== null && engine === 'late') {
          return new Promise((resolve, reject) => setTimeout(() => reject(refused()), LATE_MS));
        }
        if (pending !== null && engine === 'firefox') {
          pending.reject(new DOMException('The operation was aborted.', 'AbortError'));
        }
        return new Promise((resolve, reject) => {
          const mine = { reject };
          pending = mine;
          browser.signals.push(request.signal);
          request.signal.addEventListener('abort', () => {
            if (pending === mine) {
              pending = null;
            }
            reject(request.signal.reason);
          });
        });
      }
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
    document: { hasFocus: () => front.focused },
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
    vm.createContext({ window, chrome, CustomEvent, document: relayDocument }),
  );
  return {
    background,
    browser,
    credentials,
    window,
    PublicKeyCredential,
    // The host's port of the request under way, which kpa answers on.
    kpa: () => background.chrome.ports.at(-1),
    // The user comes back to the tab: it is visible, then focused.
    bringToFront() {
      front.visible = true;
      listening.visibilitychange.slice().forEach((fn) => fn({ isTrusted: true }));
      front.focused = true;
      listening.focus.slice().forEach((fn) => fn({ isTrusted: true }));
    },
    stop: () => messageListeners.forEach((fn) => fn({ type: 'stop-passkeys' }, { id: EXTENSION_ID })),
  };
}

// How long the browser takes to refuse a second request, in a test of one that
// takes longer than a task.
const LATE_MS = 20;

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

// A page that waits for a passkey: a conditional `get`.

const conditional = (extra = {}, more = {}) => ({ ...options(extra), mediation: 'conditional', ...more });

test('a page that waits is signed in by kpa: kpa is asked once, as a page that waits, and the browser\'s own request ends', async () => {
  const page = await load();
  const pending = page.credentials.get(conditional());
  await settle();
  assert.equal(page.browser.calls.length, 1, 'the browser has the request');
  assert.deepEqual(page.kpa().posted, [{
    v: 3,
    op: 'passkey_sign_in',
    origin: 'https://github.com',
    top_origin: 'https://github.com',
    site: 'github.com',
    allow: [],
    challenge: 'AQID',
    waiting: true,
  }]);

  page.kpa().answer(ASSERTION);
  const credential = await pending;

  assert.equal(credential instanceof page.PublicKeyCredential, true);
  assert.equal(credential.id, 'Y3JlZA');
  assert.equal(page.browser.signals[0].aborted, true);
  assert.equal(page.browser.calls.length, 1);
  await settle();
  assert.equal(page.kpa().disconnected, true);
});

test('a page that waits and is refused by kpa stays with the browser, and kpa is not asked again until the page is loaded again', async () => {
  const page = await load();
  const controller = new AbortController();
  const pending = page.credentials.get(conditional({}, { signal: controller.signal }));
  await settle();
  page.kpa().answer({ v: 3, ok: false, error: 'refused' });
  await settle();

  assert.equal(page.background.chrome.ports.length, 1);
  assert.equal(page.browser.signals[0].aborted, false, 'the browser\'s request is the page\'s');
  let state = 'pending';
  pending.then(() => { state = 'resolved'; }, () => { state = 'rejected'; });
  await settle();
  assert.equal(state, 'pending', 'and the page was told nothing');

  // The page starts over, as a single-page app does: kpa isn't asked again.
  controller.abort();
  await assert.rejects(pending, { name: 'AbortError' });
  await page.background.advance(500);
  const again = page.credentials.get(conditional());
  await settle();
  assert.equal(page.browser.calls.length, 2, 'the browser has it');
  assert.equal(page.background.chrome.ports.length, 1, 'kpa has not');
  again.catch(() => {});
});

test('every answer of kpa\'s but an assertion leaves a page that waits with the browser\'s request', async () => {
  for (const answer of [
    { v: 3, ok: false, error: 'not_found' },
    { v: 3, ok: false, error: 'another_authenticator' },
    { v: 3, ok: false, error: 'version_mismatch' },
    { v: 3, ok: false, error: 'no_display' },
    { v: 3, ok: false, error: 'daemon_unreachable' },
  ]) {
    const page = await load();
    const pending = page.credentials.get(conditional());
    await settle();
    page.kpa().answer(answer);
    let state = 'pending';
    pending.then(() => { state = 'resolved'; }, () => { state = 'rejected'; });
    await settle();
    assert.equal(state, 'pending', answer.error);
    assert.equal(page.browser.signals[0].aborted, false, answer.error);
  }
});

test('a page that waits in a tab that isn\'t in front is asked of kpa when it comes to the front, and not before', async () => {
  const page = await load({ visible: false, focused: false });
  const pending = page.credentials.get(conditional());
  await settle();
  assert.equal(page.browser.calls.length, 1, 'the browser has it at once');
  assert.equal(page.background.chrome.ports.length, 0, 'kpa hears nothing');

  page.bringToFront();
  await settle();

  assert.equal(page.background.chrome.ports.length, 1);
  assert.equal(page.kpa().posted[0].waiting, true);
  page.kpa().answer(ASSERTION);
  assert.equal((await pending).id, 'Y3JlZA');
});

test('a page that ends its request while the tab is in the background is never asked of kpa', async () => {
  const page = await load({ visible: false, focused: false });
  const controller = new AbortController();
  const pending = page.credentials.get(conditional({}, { signal: controller.signal }));
  await settle();
  controller.abort();
  await assert.rejects(pending, { name: 'AbortError' });

  page.bringToFront();
  await settle();

  assert.equal(page.background.chrome.ports.length, 0);
});

test('a request from the page\'s button, while one that waits is at kpa, ends it there and is answered', async () => {
  const page = await load();
  const waiting = page.credentials.get(conditional());
  waiting.catch(() => {});
  await settle();
  const waitingPort = page.kpa();
  assert.equal(waitingPort.disconnected, false);

  const button = page.credentials.get(options());
  await settle();
  assert.equal(waitingPort.disconnected, true, 'kpa\'s prompt for it ends');
  // The tab's place is free and the half second since the first began is what
  // the button waits for.
  await page.background.advance(500);
  assert.equal(page.background.chrome.ports.length, 2);
  assert.equal('waiting' in page.kpa().posted[0], false);
  page.kpa().answer(ASSERTION);
  assert.equal((await button).id, 'Y3JlZA');
  assert.equal(page.browser.signals[0].aborted, false, 'the browser still has the waiting page\'s request');
});

test('a tab with a request under way answers one that waits `busy`, which is not a thing the page is told', async () => {
  const page = await load();
  const other = page.background.connect(frameSender(3, PAGE, 0, PAGE));
  other.send({ challenge: 'AQID', allow: [] });
  await settle();
  assert.equal(page.background.chrome.ports.length, 1);

  const pending = page.credentials.get(conditional());
  await settle();

  assert.equal(page.background.chrome.ports.length, 1, 'kpa was asked nothing more');
  let state = 'pending';
  pending.then(() => { state = 'resolved'; }, () => { state = 'rejected'; });
  await settle();
  assert.equal(state, 'pending');
  assert.equal(page.browser.signals[0].aborted, false);
});

test('a page that is navigated away from ends a request that waits and is at kpa: its prompt ends', async () => {
  const page = await load();
  const pending = page.credentials.get(conditional());
  pending.catch(() => {});
  await settle();
  const port = page.kpa();

  page.window.dispatchEvent(new Event('pagehide'));
  await settle();

  assert.equal(port.disconnected, true);
});

test('a page that waits, with passkeys off or a relay told to stop, has the browser\'s request and kpa hears nothing', async () => {
  const off = await load({ passkeysOn: false });
  off.credentials.get(conditional()).catch(() => {});
  await settle();
  assert.equal(off.background.chrome.ports.length, 0);
  assert.equal(off.browser.signals[0].aborted, false);

  const stopped = await load();
  stopped.stop();
  stopped.credentials.get(conditional()).catch(() => {});
  await settle();
  assert.equal(stopped.background.chrome.ports.length, 0);
});

// What a page that makes a second conditional `get` without ending the first is
// answered, in each browser's way of treating the second.

const SECOND = { challenge: new Uint8Array([4, 5, 6]) };

test('in Firefox, which aborts the first, kpa is offered the second, once, and the page is signed in', async () => {
  const page = await load({ engine: 'firefox' });
  const first = page.credentials.get(conditional());
  first.catch(() => {});

  const second = page.credentials.get(conditional(SECOND));
  await settle();

  assert.equal(page.background.chrome.ports.length, 1, 'kpa was offered one request');
  assert.equal(page.kpa().posted[0].challenge, 'BAUG', 'the second');
  assert.equal(page.kpa().posted[0].waiting, true);
  page.kpa().answer(ASSERTION);
  assert.equal((await second).id, 'Y3JlZA');
  await assert.rejects(first, { name: 'AbortError' });
});

test('in Firefox, a first request that kpa has is ended with it, and the second is offered', async () => {
  const page = await load({ engine: 'firefox' });
  const first = page.credentials.get(conditional());
  first.catch(() => {});
  await settle();
  const firstPort = page.kpa();
  assert.equal(page.background.chrome.ports.length, 1);
  assert.equal(firstPort.disconnected, false);

  const second = page.credentials.get(conditional(SECOND));
  await settle();
  assert.equal(firstPort.disconnected, true, 'kpa\'s prompt for the first ends');

  await page.background.advance(500);
  assert.equal(page.background.chrome.ports.length, 2, 'the live request is offered');
  assert.equal(page.kpa().posted[0].challenge, 'BAUG');
  page.kpa().answer(ASSERTION);
  assert.equal((await second).id, 'Y3JlZA');
});

test('in Chromium, which refuses the second, kpa is offered the first, once, and the page is signed in', async () => {
  for (const engine of ['chromium', 'late']) {
    const page = await load({ engine });
    const first = page.credentials.get(conditional());
    const second = page.credentials.get(conditional(SECOND));
    second.catch(() => {});

    await settle();
    await new Promise((resolve) => setTimeout(resolve, LATE_MS + 10));
    await settle();

    assert.equal(page.background.chrome.ports.length, 1, `${engine}: kpa was offered one request`);
    assert.equal(page.kpa().posted[0].challenge, 'AQID', `${engine}: the first`);
    assert.equal(page.kpa().disconnected, false, `${engine}: and it is still live`);
    await assert.rejects(second, { name: 'OperationError' });
    page.kpa().answer(ASSERTION);
    assert.equal((await first).id, 'Y3JlZA', engine);
  }
});

test('after a deny kpa isn\'t asked again, whether the browser aborts the first or refuses the second', async () => {
  for (const engine of ['firefox', 'chromium', 'late']) {
    const page = await load({ engine });
    const first = page.credentials.get(conditional());
    first.catch(() => {});
    await settle();
    page.kpa().answer({ v: 3, ok: false, error: 'refused' });
    await settle();

    const second = page.credentials.get(conditional(SECOND));
    second.catch(() => {});
    await settle();
    await page.background.advance(500);
    await new Promise((resolve) => setTimeout(resolve, LATE_MS + 10));
    await settle();

    assert.equal(page.background.chrome.ports.length, 1, `${engine}: kpa was asked once`);
  }
});

test('a request that the page ends before kpa answers gives its turn back', async () => {
  for (const engine of ['firefox', 'chromium']) {
    const page = await load({ engine });
    const controller = new AbortController();
    const first = page.credentials.get(conditional({}, { signal: controller.signal }));
    await settle();
    assert.equal(page.background.chrome.ports.length, 1);

    controller.abort();
    await assert.rejects(first, { name: 'AbortError' });
    const second = page.credentials.get(conditional(SECOND));
    await settle();
    await page.background.advance(500);

    assert.equal(page.background.chrome.ports.length, 2, `${engine}: the next is offered`);
    page.kpa().answer(ASSERTION);
    assert.equal((await second).id, 'Y3JlZA', engine);
  }
});

test('a tab that is busy answers a request that waits without asking kpa, and leaves the turn to the next', async () => {
  const page = await load();
  const other = page.background.connect(frameSender(3, PAGE, 0, PAGE));
  other.send({ challenge: 'AQID', allow: [] });
  await settle();
  assert.equal(page.background.chrome.ports.length, 1, 'the tab has a request under way');
  const first = page.credentials.get(conditional());
  first.catch(() => {});
  await settle();
  assert.equal(page.background.chrome.ports.length, 1, 'the first is answered busy, and kpa is not asked');

  other.close();
  await settle();
  const second = page.credentials.get(conditional(SECOND));
  await settle();
  await page.background.advance(500);

  assert.equal(page.background.chrome.ports.length, 2, 'the next is offered');
  assert.equal(page.kpa().posted[0].challenge, 'BAUG');
  assert.equal(page.kpa().posted[0].waiting, true);
  page.kpa().answer(ASSERTION);
  assert.equal((await second).id, 'Y3JlZA');
});

