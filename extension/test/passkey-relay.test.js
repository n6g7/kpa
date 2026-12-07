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

function loadRelay() {
  const window = new EventTarget();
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
  const context = vm.createContext({ window, chrome, CustomEvent });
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
    load,
    // What the script holds in its world: `globalThis.kpaPasskeyRelay`.
    holds: () => vm.runInContext('typeof globalThis.kpaPasskeyRelay', context) !== 'undefined',
  };
}

const REQUEST_1 = { id: 1, challenge: 'AQID', allow: ['aWQx'] };

test('a request is one connection to the background, which carries the challenge, the ids and the site\'s id', async () => {
  const relay = loadRelay();
  assert.equal(relay.send({ ...REQUEST_1, rpId: 'github.com' }), true, 'taken');
  assert.equal(relay.background.connections.length, 1);
  const [connection] = relay.background.connections;
  assert.equal(connection.name, 'passkey');
  assert.deepEqual(connection.posted, [{ type: 'sign-in', challenge: 'AQID', allow: ['aWQx'], rpId: 'github.com' }]);
  assert.deepEqual(relay.answers, []);
});

test('the site\'s id is left out when the page gave none, and passed as it is when it did', async () => {
  const relay = loadRelay();
  relay.send(REQUEST_1);
  assert.deepEqual(relay.background.connections[0].posted, [{ type: 'sign-in', challenge: 'AQID', allow: ['aWQx'] }]);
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
  assert.deepEqual(Object.keys(relay.background.connections[0].posted[0]).sort(), ['allow', 'challenge', 'type']);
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
  assert.equal(relay.holds(), false);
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

test('run twice in one page, it is one relay', async () => {
  const relay = loadRelay();
  assert.equal(relay.holds(), true);
  relay.load();
  assert.equal(relay.listeners(), 1);
  relay.send(REQUEST_1);
  assert.equal(relay.background.connections.length, 1);
});

test('it uses nothing of the page but its events, and never throws into it', async () => {
  // The context holds no `document`, no `navigator` and no `location`: a script
  // that reached for one would throw.
  const relay = loadRelay();
  relay.send(REQUEST_1);
  relay.background.connections[0].answer({ v: 3, ok: true, ...ASSERTION });
  await settle();
  assert.equal(relay.answers.length, 1);
});
