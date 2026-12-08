// The relay, passkey-relay.js, in a fresh context with a window the test sends
// the page script's events to, and a background whose connections it holds.

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const { test } = require('node:test');
const { EXTENSION_ID, settle } = require('./helpers');

const SOURCE = fs.readFileSync(path.join(__dirname, '..', 'passkey-relay.js'), 'utf8');

const REQUEST = 'kpa-passkey-request';
const CANCEL = 'kpa-passkey-cancel';
const ANSWER = 'kpa-passkey-answer';

const ASSERTION = {
  credential_id: 'Y3JlZA',
  client_data: 'e30',
  authenticator_data: 'AAEC',
  signature: 'c2ln',
  user_handle: 'dXNlcg',
};

// A connection to the background, as the relay holds it.
class FakeConnection {
  constructor(name) {
    this.name = name;
    this.posted = [];
    this.disconnected = false;
    this.messageListeners = [];
    this.disconnectListeners = [];
    this.onMessage = { addListener: (fn) => this.messageListeners.push(fn) };
    this.onDisconnect = { addListener: (fn) => this.disconnectListeners.push(fn) };
  }

  postMessage(message) {
    this.posted.push(JSON.parse(JSON.stringify(message)));
  }

  disconnect() {
    this.disconnected = true;
  }

  // The background answers.
  answer(message) {
    this.messageListeners.forEach((fn) => fn(message));
  }

  // The background closes the connection.
  hangUp() {
    this.disconnected = true;
    this.disconnectListeners.forEach((fn) => fn(this));
  }
}

// The window the relay is in: `location` is its URL's origin, `origin` the
// document's own, which is 'null' for a sandboxed one whatever its URL says;
// `parents` is the windows above it, nearest first, each as its URL's origin or
// 'cross' for one whose `location` this window can't read; `policy` is what
// `document.featurePolicy.allowsFeature` says of passkeys, or none, for a
// browser without the API.
function loadRelay({
  secure = true, location = 'https://github.com', origin = location, parents = [], policy,
} = {}) {
  const window = new EventTarget();
  window.isSecureContext = secure;
  window.location = { origin: location };
  window.origin = origin;
  window.parent = window;
  let above = window;
  for (const parentOrigin of parents) {
    const frame = {};
    Object.defineProperty(frame, 'location', {
      get() {
        if (parentOrigin === 'cross') {
          throw new DOMException('Blocked a frame from accessing a cross-origin frame.', 'SecurityError');
        }
        return { origin: parentOrigin };
      },
    });
    frame.parent = frame;
    above.parent = frame;
    above = frame;
  }
  const asked = [];
  const document = policy === undefined
    ? {}
    : { featurePolicy: { allowsFeature: (feature) => { asked.push(feature); return policy; } } };
  const background = { connections: [], onConnect: () => {} };
  const messageListeners = [];
  const chrome = {
    runtime: {
      id: EXTENSION_ID,
      connect: ({ name }) => {
        background.onConnect();
        const connection = new FakeConnection(name);
        background.connections.push(connection);
        return connection;
      },
      onMessage: {
        addListener: (fn) => messageListeners.push(fn),
        removeListener: (fn) => messageListeners.splice(messageListeners.indexOf(fn), 1),
      },
    },
  };
  const context = vm.createContext({ window, chrome, CustomEvent, document });
  const load = () => vm.runInContext(SOURCE, context, { filename: 'passkey-relay.js' });
  load();

  // What the page script tells it, as the page script would: whether the relay
  // took the request.
  const answers = [];
  window.addEventListener(ANSWER, (event) => answers.push(JSON.parse(event.detail)));
  const send = (request) => !window.dispatchEvent(new CustomEvent(REQUEST, {
    cancelable: true,
    detail: typeof request === 'string' ? request : JSON.stringify(request),
  }));
  return {
    window,
    chrome,
    background,
    answers,
    send,
    cancel: (id) => window.dispatchEvent(new CustomEvent(CANCEL, { detail: JSON.stringify({ id }) })),
    // The background tells it a message, as from `sender`.
    tell: (message, sender = { id: EXTENSION_ID }) => messageListeners.forEach((fn) => fn(message, sender)),
    listeners: () => messageListeners.length,
    // What the relay asked the permissions policy about.
    policyAsked: asked,
  };
}

const REQUEST_1 = { id: 1, challenge: 'AQID', allow: ['aWQx'] };

test('a request is one connection to the background, which carries the challenge, the ids and the site\'s id', async () => {
  const relay = loadRelay();
  assert.equal(relay.send({ ...REQUEST_1, rpId: 'github.com' }), true, 'taken');
  assert.equal(relay.background.connections.length, 1);
  const [connection] = relay.background.connections;
  assert.equal(connection.name, 'passkey');
  assert.deepEqual(connection.posted, [{ challenge: 'AQID', allow: ['aWQx'], rpId: 'github.com' }]);
  assert.deepEqual(relay.answers, []);
});

test('the site\'s id is left out when the page gave none, and passed as it is when it did', async () => {
  const relay = loadRelay();
  relay.send(REQUEST_1);
  assert.deepEqual(relay.background.connections[0].posted, [{ challenge: 'AQID', allow: ['aWQx'] }]);
  for (const rpId of ['GitHub.com', 'github.com.', '', ' x ']) {
    const other = loadRelay();
    other.send({ ...REQUEST_1, rpId });
    assert.equal(other.background.connections[0].posted[0].rpId, rpId);
  }
});

test('whatever else the page puts in the request goes nowhere: the origin is the background\'s to read', async () => {
  const relay = loadRelay();
  relay.send({
    ...REQUEST_1,
    origin: 'https://evil.example',
    top_origin: 'https://evil.example',
    site: 'evil.example',
    type: 'fill',
    op: 'fill',
    v: 9,
  });
  assert.deepEqual(Object.keys(relay.background.connections[0].posted[0]).sort(), ['allow', 'challenge']);
});

test('a request that isn\'t in the page script\'s form is not taken, and no connection is made', async () => {
  const requests = [
    'not json',
    'null',
    '7',
    '"x"',
    '[]',
    { challenge: 'AQID', allow: [] },
    { ...REQUEST_1, id: '1' },
    { ...REQUEST_1, id: 1.5 },
    { ...REQUEST_1, id: Number.MAX_SAFE_INTEGER + 2 },
    { ...REQUEST_1, challenge: 'AQ ID' },
    { ...REQUEST_1, challenge: 'AQID=' },
    { ...REQUEST_1, challenge: 7 },
    { ...REQUEST_1, challenge: undefined },
    { ...REQUEST_1, allow: 'aWQx' },
    { ...REQUEST_1, allow: [7] },
    { ...REQUEST_1, allow: ['a b'] },
    { ...REQUEST_1, allow: undefined },
    { ...REQUEST_1, rpId: 7 },
    { ...REQUEST_1, rpId: null },
  ];
  for (const request of requests) {
    const relay = loadRelay();
    assert.equal(relay.send(request), false, JSON.stringify(request));
    assert.equal(relay.background.connections.length, 0, JSON.stringify(request));
  }
});

test('a request whose detail isn\'t text is not taken', async () => {
  const relay = loadRelay();
  relay.window.addEventListener(REQUEST, () => {});
  const taken = !relay.window.dispatchEvent(new CustomEvent(REQUEST, { cancelable: true, detail: { id: 1, challenge: 'AQID', allow: [] } }));
  assert.equal(taken, false);
  assert.equal(relay.background.connections.length, 0);
});

test('a background that can\'t be reached leaves the request to the page script: it isn\'t taken', async () => {
  const relay = loadRelay();
  relay.background.onConnect = () => {
    throw new Error('Extension context invalidated.');
  };
  assert.equal(relay.send(REQUEST_1), false);
  // The next try, with the background back, is taken.
  relay.background.onConnect = () => {};
  assert.equal(relay.send({ ...REQUEST_1, id: 2 }), true);
});

test('a connection that takes no message is closed, and the request is not taken', async () => {
  const relay = loadRelay();
  const { connect } = relay.chrome.runtime;
  relay.chrome.runtime.connect = (options) => {
    const connection = connect(options);
    connection.postMessage = () => {
      throw new Error('Attempting to use a disconnected port object');
    };
    return connection;
  };
  assert.equal(relay.send(REQUEST_1), false);
  assert.equal(relay.background.connections[0].disconnected, true);
});

test('an assertion goes to the page script with its five values and nothing else of kpa\'s answer', async () => {
  const relay = loadRelay();
  relay.send(REQUEST_1);
  const [connection] = relay.background.connections;
  connection.answer({ v: 3, ok: true, ...ASSERTION, db: 'personal', detail: 'x', extra: { a: 1 } });
  assert.deepEqual(relay.answers, [{ id: 1, outcome: 'signed', assertion: ASSERTION }]);
  assert.equal(connection.disconnected, true, 'the connection is closed once it has the answer');
});

test('a refusal goes to the page script as one', async () => {
  const relay = loadRelay();
  relay.send(REQUEST_1);
  relay.background.connections[0].answer({ v: 3, ok: false, error: 'refused' });
  assert.deepEqual(relay.answers, [{ id: 1, outcome: 'refused' }]);
});

test('every other answer is the browser\'s to give, whatever it says', async () => {
  const answers = [
    { v: 3, ok: false, error: 'not_found' },
    { v: 3, ok: false, error: 'another_authenticator' },
    { v: 3, ok: false, error: 'site_mismatch' },
    { v: 3, ok: false, error: 'busy' },
    { v: 3, ok: false, error: 'version_mismatch', detail: 'update kpa' },
    { v: 3, ok: false, error: 'host_unavailable', detail: 'Specified native messaging host not found.' },
    { v: 3, ok: false },
    { v: 3, ok: true },
    { v: 3, ok: true, ...ASSERTION, signature: 7 },
    { v: 3, ok: true, credential_id: 'Y3JlZA' },
    { v: 3, ok: 'true', ...ASSERTION },
    null,
    undefined,
    'refused',
    7,
  ];
  for (const answer of answers) {
    const relay = loadRelay();
    relay.send(REQUEST_1);
    relay.background.connections[0].answer(answer);
    assert.deepEqual(relay.answers, [{ id: 1, outcome: 'browser' }], JSON.stringify(answer));
  }
});

test('the answer carries nothing of kpa\'s error: not its detail, nor a database', async () => {
  const relay = loadRelay();
  relay.send(REQUEST_1);
  relay.background.connections[0].answer({ v: 3, ok: false, error: 'host_unavailable', detail: 'secret detail', db: 'work' });
  assert.doesNotMatch(JSON.stringify(relay.answers), /secret|work|host_unavailable/);
});

test('a background that closes the connection with no answer leaves the request to the browser', async () => {
  const relay = loadRelay();
  relay.send(REQUEST_1);
  relay.background.connections[0].hangUp();
  assert.deepEqual(relay.answers, [{ id: 1, outcome: 'browser' }]);
});

test('an answer comes once: a late one, or a close after it, tells the page script nothing more', async () => {
  const relay = loadRelay();
  relay.send(REQUEST_1);
  const [connection] = relay.background.connections;
  connection.answer({ v: 3, ok: false, error: 'refused' });
  connection.answer({ v: 3, ok: true, ...ASSERTION });
  connection.hangUp();
  assert.deepEqual(relay.answers, [{ id: 1, outcome: 'refused' }]);
});

test('it holds one request at a time: another is not taken, and the first is undisturbed', async () => {
  const relay = loadRelay();
  assert.equal(relay.send(REQUEST_1), true);
  assert.equal(relay.send({ ...REQUEST_1, id: 2 }), false);
  assert.equal(relay.background.connections.length, 1);
  relay.background.connections[0].answer({ v: 3, ok: false, error: 'not_found' });
  assert.deepEqual(relay.answers, [{ id: 1, outcome: 'browser' }]);
  assert.equal(relay.send({ ...REQUEST_1, id: 2 }), true, 'room again once the first is answered');
  assert.equal(relay.background.connections.length, 2);
});

test('the page ending its request closes the connection and tells the page script nothing', async () => {
  const relay = loadRelay();
  relay.send(REQUEST_1);
  relay.cancel(1);
  assert.equal(relay.background.connections[0].disconnected, true);
  assert.deepEqual(relay.answers, []);
  // An answer, or a close, that comes after is nobody's.
  relay.background.connections[0].answer({ v: 3, ok: true, ...ASSERTION });
  relay.background.connections[0].hangUp();
  assert.deepEqual(relay.answers, []);
  assert.equal(relay.send({ ...REQUEST_1, id: 2 }), true, 'and there is room for the next');
});

test('an end for another request, or in no form, ends nothing', async () => {
  const relay = loadRelay();
  relay.send(REQUEST_1);
  relay.cancel(2);
  for (const detail of ['x', 'null', '7', '{}', '{"id":"1"}']) {
    relay.window.dispatchEvent(new CustomEvent(CANCEL, { detail }));
  }
  assert.equal(relay.background.connections[0].disconnected, false);
});

test('told to stop, it ends its request to the browser, closes the connection and takes no more', async () => {
  const relay = loadRelay();
  relay.send(REQUEST_1);
  relay.tell({ type: 'stop-passkeys' });
  assert.equal(relay.background.connections[0].disconnected, true);
  assert.deepEqual(relay.answers, [{ id: 1, outcome: 'browser' }]);
  assert.equal(relay.send({ ...REQUEST_1, id: 2 }), false, 'not taken: the browser\'s from now on');
  assert.equal(relay.background.connections.length, 1);
  assert.equal(relay.listeners(), 0);
});

test('told to stop with nothing under way, it just stops', async () => {
  const relay = loadRelay();
  relay.tell({ type: 'stop-passkeys' });
  assert.deepEqual(relay.answers, []);
  assert.equal(relay.send(REQUEST_1), false);
});

test('only the extension\'s own `stop-passkeys` stops it: not the badge\'s `stop`, another extension\'s, or the page\'s', async () => {
  const relay = loadRelay();
  relay.tell({ type: 'stop' });
  relay.tell({ type: 'stop-passkeys' }, { id: 'someone-else' });
  relay.tell({ type: 'stop-passkeys' }, {});
  relay.tell(undefined);
  relay.tell(null);
  relay.tell({ type: 'has-login-form' });
  assert.equal(relay.send(REQUEST_1), true);
  assert.deepEqual(relay.answers, []);
});

test('the page ending, by navigation, ends its request: the connection closes and the page script is told it is refused', async () => {
  const relay = loadRelay();
  relay.send(REQUEST_1);
  relay.window.dispatchEvent(new Event('pagehide'));
  assert.equal(relay.background.connections[0].disconnected, true);
  assert.deepEqual(relay.answers, [{ id: 1, outcome: 'refused' }]);
  // What the connection does after that is nobody's.
  relay.background.connections[0].hangUp();
  assert.deepEqual(relay.answers, [{ id: 1, outcome: 'refused' }]);
});

test('a page the browser keeps and shows again, with no request under way, can ask again', async () => {
  const relay = loadRelay();
  relay.send(REQUEST_1);
  relay.window.dispatchEvent(new Event('pagehide'));
  relay.window.dispatchEvent(new Event('pageshow'));
  assert.equal(relay.send({ ...REQUEST_1, id: 2 }), true);
  assert.equal(relay.background.connections.length, 2);
});

test('a page that goes with nothing under way tells no one anything', async () => {
  const relay = loadRelay();
  relay.window.dispatchEvent(new Event('pagehide'));
  assert.deepEqual(relay.answers, []);
});

test('a relay that was told to stop doesn\'t answer a page that goes', async () => {
  const relay = loadRelay();
  relay.tell({ type: 'stop-passkeys' });
  relay.window.dispatchEvent(new Event('pagehide'));
  assert.deepEqual(relay.answers, []);
});

test('it asks of a document what the browser asks of its own `get`: a request from one that is secure, of one origin and allowed is taken', async () => {
  for (const options of [
    {},
    { parents: ['https://github.com'] },
    { parents: ['https://github.com', 'https://github.com'] },
    { policy: true },
    { location: 'http://localhost:8080' },
  ]) {
    const relay = loadRelay(options);
    assert.equal(relay.send(REQUEST_1), true, JSON.stringify(options));
  }
  const relay = loadRelay({ policy: true });
  relay.send(REQUEST_1);
  assert.deepEqual(relay.policyAsked, ['publickey-credentials-get']);
});

test('a document that isn\'t a secure context is not served', async () => {
  const relay = loadRelay({ secure: false });
  assert.equal(relay.send(REQUEST_1), false);
  assert.equal(relay.background.connections.length, 0);
});

test('a document whose own origin is opaque, as a sandboxed one\'s is, is not served, however its URL reads', async () => {
  // `location.origin` is the URL's origin; `window.origin` is the document's.
  for (const options of [
    { location: 'https://github.com', origin: 'null' },
    { location: 'http://localhost:8080', origin: 'null' },
    { location: 'https://github.com', origin: 'https://evil.example' },
  ]) {
    const relay = loadRelay(options);
    assert.equal(relay.send(REQUEST_1), false, JSON.stringify(options));
    assert.equal(relay.background.connections.length, 0);
  }
});

test('a frame with an ancestor of another origin is not served, whether it is the top or one between', async () => {
  for (const parents of [
    ['cross'],
    ['https://other.example'],
    ['https://github.com:8443'],
    ['http://github.com'],
    ['cross', 'https://github.com'],
    ['https://github.com', 'cross'],
    ['https://github.com', 'https://other.example', 'https://github.com'],
  ]) {
    const relay = loadRelay({ parents });
    assert.equal(relay.send(REQUEST_1), false, JSON.stringify(parents));
    assert.equal(relay.background.connections.length, 0, JSON.stringify(parents));
  }
});

test('a page whose permissions policy turns passkeys off is not served', async () => {
  const relay = loadRelay({ policy: false });
  assert.equal(relay.send(REQUEST_1), false);
  assert.deepEqual(relay.policyAsked, ['publickey-credentials-get']);
  assert.equal(relay.background.connections.length, 0);
});

test('a window that can\'t say what it is, or a policy that throws, is not served', async () => {
  const relay = loadRelay({ policy: true });
  relay.window.location = null;
  assert.equal(relay.send(REQUEST_1), false);
  const throwing = loadRelay({ policy: true });
  throwing.window.isSecureContext = undefined;
  assert.equal(throwing.send(REQUEST_1), false);
});

test('a request longer than kpa takes is not taken, wherever it is long', async () => {
  const unit = 'A'.repeat(1024);
  const cases = {
    'a challenge': { ...REQUEST_1, challenge: unit.repeat(49) },
    'ids that together are': { ...REQUEST_1, allow: Array.from({ length: 50 }, () => unit) },
    'a site\'s id': { ...REQUEST_1, rpId: 'a'.repeat(49 * 1024) },
    'all three together': { ...REQUEST_1, challenge: unit.repeat(20), allow: [unit.repeat(20)], rpId: 'a'.repeat(10 * 1024) },
  };
  for (const [what, request] of Object.entries(cases)) {
    const relay = loadRelay();
    assert.equal(relay.send(request), false, what);
    assert.equal(relay.background.connections.length, 0, what);
  }
  const edge = loadRelay();
  assert.equal(edge.send({ ...REQUEST_1, challenge: unit.repeat(48), allow: [] }), true, 'the most it takes');
});

test('it uses nothing of the page but its events, and never throws into it', async () => {
  // The context holds no `navigator`: a script that reached for one would throw.
  const relay = loadRelay();
  relay.send(REQUEST_1);
  relay.background.connections[0].answer({ v: 3, ok: true, ...ASSERTION });
  await settle();
  assert.equal(relay.answers.length, 1);
});
