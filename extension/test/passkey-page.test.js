// The page script, passkey-page.js, in a fresh context with a page of its own
// (a window, `navigator.credentials` and a `PublicKeyCredential` that refuse
// the objects the script makes, as the browser's do), a relay that takes the
// requests or doesn't, and a clock the test moves.

const assert = require('node:assert/strict');
const { test } = require('node:test');
const { run, settle } = require('./helpers');

const REQUEST = 'kpa-passkey-request';
const CANCEL = 'kpa-passkey-cancel';
const ANSWER = 'kpa-passkey-answer';

const ASSERTION = {
  credential_id: 'Y3JlZA',
  client_data: 'eyJ0eXBlIjoid2ViYXV0aG4uZ2V0In0',
  authenticator_data: 'AAECAw',
  signature: 'c2ln',
  user_handle: 'dXNlcg',
};

const bytes = (buffer) => [...new Uint8Array(buffer)];
const text = (buffer) => Buffer.from(buffer).toString();

// What a page has around a script that is loaded into it, a relay that takes
// the requests or doesn't, and a clock the test moves.
function loadPage({ secure = true, focused = true } = {}) {
  const window = new EventTarget();
  const clock = { now: 0, next: 0, timers: [] };
  window.isSecureContext = secure;
  window.setTimeout = (fn, ms) => {
    clock.next += 1;
    clock.timers.push({ id: clock.next, fn, at: clock.now + ms });
    return clock.next;
  };
  window.clearTimeout = (id) => {
    clock.timers = clock.timers.filter((timer) => timer.id !== id);
  };
  // What the browser's own `get` is called with, and answers.
  const browser = { calls: [], answer: () => Promise.resolve('the browser\'s own') };
  class CredentialsContainer {
    get() {
      browser.calls.push({ self: this, args: [...arguments] });
      return browser.answer();
    }
  }
  const credentials = new CredentialsContainer();
  const original = CredentialsContainer.prototype.get;
  const refuse = () => {
    throw new TypeError('Illegal invocation');
  };
  class AuthenticatorAssertionResponse {
    get clientDataJSON() { return refuse(); }

    get authenticatorData() { return refuse(); }

    get signature() { return refuse(); }

    get userHandle() { return refuse(); }
  }
  class PublicKeyCredential {
    constructor() { throw new TypeError('Illegal constructor'); }

    get id() { return refuse(); }

    get rawId() { return refuse(); }

    get response() { return refuse(); }

    get type() { return refuse(); }

    getClientExtensionResults() { return refuse(); }
  }
  // What a page asks a browser before it asks for a passkey that waits.
  const features = {
    isConditionalMediationAvailable: () => Promise.resolve(true),
    getClientCapabilities: () => Promise.resolve({ conditionalGet: true }),
  };
  Object.assign(PublicKeyCredential, features);
  window.PublicKeyCredential = PublicKeyCredential;
  window.AuthenticatorAssertionResponse = AuthenticatorAssertionResponse;

  const focus = { on: focused };
  const document = { hasFocus: () => focus.on };

  // The relay, which takes a request by cancelling its event, as the real one
  // does.
  const relay = { taking: true, requests: [], cancels: [] };
  window.addEventListener(REQUEST, (event) => {
    relay.requests.push(JSON.parse(event.detail));
    if (relay.taking) {
      event.preventDefault();
    }
  });
  window.addEventListener(CANCEL, (event) => relay.cancels.push(JSON.parse(event.detail)));
  relay.answer = (outcome, id = relay.requests.at(-1).id) => {
    EventTarget.prototype.dispatchEvent.call(
      window,
      new CustomEvent(ANSWER, { detail: JSON.stringify({ id, ...outcome }) }),
    );
  };

  run('passkey-page.js', {
    window,
    navigator: { credentials: secure ? credentials : undefined },
    document,
    ...(secure && { PublicKeyCredential }),
    AuthenticatorAssertionResponse,
    AbortSignal,
    CustomEvent,
    DOMException,
    EventTarget,
  });

  return {
    window,
    credentials,
    container: CredentialsContainer.prototype,
    original,
    features,
    browser,
    relay,
    PublicKeyCredential,
    AuthenticatorAssertionResponse,
    // The window gets the focus back, as the browser tells the page.
    focus() {
      focus.on = true;
      window.dispatchEvent(new Event('focus'));
    },
    lose() {
      focus.on = false;
    },
    // Time goes by, `ms` milliseconds.
    async advance(ms) {
      const until = clock.now + ms;
      for (;;) {
        const due = clock.timers.filter((timer) => timer.at <= until).sort((a, b) => a.at - b.at)[0];
        if (!due) {
          break;
        }
        clock.timers = clock.timers.filter((timer) => timer !== due);
        clock.now = due.at;
        due.fn();
        await settle();
      }
      clock.now = until;
      await settle();
    },
    timers: () => clock.timers.length,
  };
}

const challenge = () => new Uint8Array([1, 2, 3]).buffer;
const publicKey = (extra = {}) => ({ publicKey: { challenge: challenge(), ...extra } });

// A promise's state once the test has let it settle.
async function stateOf(promise) {
  const seen = {};
  promise.then((value) => { seen.resolved = value; }, (error) => { seen.rejected = error; });
  await settle();
  return seen;
}

test('a passkey request from a site\'s button goes to the relay, and the browser\'s own `get` is not called', async () => {
  for (const options of [
    publicKey(),
    { ...publicKey(), mediation: 'optional' },
    { ...publicKey(), mediation: 'required' },
    { ...publicKey(), signal: new AbortController().signal },
    { ...publicKey(), mediation: undefined, signal: undefined },
  ]) {
    const page = loadPage();
    const pending = page.credentials.get(options);
    assert.equal(page.relay.requests.length, 1);
    assert.equal(page.browser.calls.length, 0);
    assert.deepEqual(await stateOf(pending), {}, 'still waiting for kpa');
  }
});

test('every other call is the browser\'s own, with the receiver and the arguments the page gave', async () => {
  const cases = {
    'no arguments': [],
    'no options': [undefined],
    'empty options': [{}],
    'a password': [{ password: true }],
    'a federated credential': [{ federated: { providers: ['https://idp.example'] } }],
    'a silent request': [{ ...publicKey(), mediation: 'silent' }],
    'an immediate request': [{ ...publicKey(), mediation: 'immediate' }],
    'a mediation it doesn\'t know': [{ ...publicKey(), mediation: 'later' }],
    'a passkey that waits, with an extension kpa has no output for': [
      { ...publicKey({ extensions: { prf: {} } }), mediation: 'conditional' },
    ],
    'a passkey that waits, with a signal that isn\'t one': [
      { ...publicKey(), mediation: 'conditional', signal: {} },
    ],
    'a passkey that waits, with a challenge that is text': [
      { ...publicKey({ challenge: 'abc' }), mediation: 'conditional' },
    ],
    'a passkey that waits, beside a password': [{ ...publicKey(), mediation: 'conditional', password: true }],
    'a passkey asked beside a password': [{ ...publicKey(), password: true }],
    'a passkey asked beside another kind': [{ ...publicKey(), identity: {} }],
    'no passkey': [{ publicKey: null }],
    'a passkey that is no object': [{ publicKey: 'x' }],
    'options that are no object': ['x'],
    'a null': [null],
  };
  for (const [what, args] of Object.entries(cases)) {
    const page = loadPage();
    const result = await page.credentials.get(...args);
    assert.equal(result, 'the browser\'s own', what);
    assert.equal(page.relay.requests.length, 0, what);
    assert.equal(page.browser.calls.length, 1, what);
    assert.equal(page.browser.calls[0].self, page.credentials, what);
    assert.equal(page.browser.calls[0].args.length, args.length, what);
    args.forEach((arg, i) => assert.equal(page.browser.calls[0].args[i], arg, `${what}: argument ${i} as given`));
  }
});

test('a call on something that isn\'t `navigator.credentials` is the browser\'s own, which refuses it its way', async () => {
  const page = loadPage();
  const stranger = {};
  await page.container.get.call(stranger, publicKey());
  assert.equal(page.browser.calls[0].self, stranger);
  assert.equal(page.relay.requests.length, 0);
});

test('what the browser\'s `get` answers or throws is what the page gets, for a call it hands over', async () => {
  const page = loadPage();
  const error = new DOMException('no', 'NotSupportedError');
  page.browser.answer = () => Promise.reject(error);
  await assert.rejects(page.credentials.get({ ...publicKey(), mediation: 'silent' }), (caught) => caught === error);
  const credential = { id: 'the browser\'s' };
  page.browser.answer = () => Promise.resolve(credential);
  assert.equal(await page.credentials.get({ ...publicKey(), mediation: 'silent' }), credential);
});

test('without a secure context the script leaves everything as the browser has it', async () => {
  const page = loadPage({ secure: false });
  assert.equal(page.container.get, page.original);
});

test('the replacement is where the browser\'s `get` was, and has its name and length, and no prototype', async () => {
  const page = loadPage();
  assert.notEqual(page.container.get, page.original);
  assert.equal(page.container.get.name, 'get');
  assert.equal(page.container.get.length, 0);
  assert.equal(page.container.get.hasOwnProperty('prototype'), false);
  assert.throws(() => new page.container.get(), TypeError);
  assert.equal(page.credentials.get, page.container.get, 'on the prototype, as the browser has it');
  assert.equal(Object.hasOwn(page.credentials, 'get'), false);
});

test('the request has the challenge, the ids it accepts and the site\'s id, and nothing else', async () => {
  const page = loadPage();
  page.credentials.get({
    publicKey: {
      challenge: new Uint8Array([0xfb, 0xff, 0xbf, 4]).buffer,
      rpId: 'github.com',
      allowCredentials: [
        { type: 'public-key', id: new Uint8Array([1, 2, 3]), transports: ['usb'] },
        { type: 'public-key', id: new Uint8Array([0xfb, 0xff]).buffer },
      ],
      userVerification: 'required',
      extensions: { uvm: true },
      timeout: 60000,
    },
    mediation: 'required',
  });
  assert.deepEqual(page.relay.requests, [{
    id: 1,
    challenge: '-_-_BA',
    allow: ['AQID', '-_8'],
    rpId: 'github.com',
  }]);
});

test('the challenge and the ids are the bytes a buffer or a view shows, at its offset and length', async () => {
  const page = loadPage();
  const backing = new Uint8Array([9, 9, 1, 2, 3, 9, 9]);
  page.credentials.get(publicKey({
    challenge: new DataView(backing.buffer, 2, 3),
    allowCredentials: [
      { type: 'public-key', id: new Uint8Array(backing.buffer, 2, 3) },
      { type: 'public-key', id: new Uint16Array(new Uint8Array([1, 0, 2, 0]).buffer) },
      { type: 'public-key', id: new Uint8Array(0) },
    ],
  }));
  assert.equal(page.relay.requests[0].challenge, 'AQID');
  assert.deepEqual(page.relay.requests[0].allow, ['AQID', 'AQACAA', '']);
});

test('extensions kpa has no output for send the whole request to the browser, and the others are no reason to', async () => {
  const left = [
    { prf: { eval: { first: new Uint8Array(32) } } },
    { largeBlob: { read: true } },
    { credBlob: true },
    { getCredBlob: true },
    { hmacGetSecret: { salt1: new Uint8Array(32) } },
    { devicePubKey: { attestation: 'none' } },
    { somethingNew: true },
    { uvm: true, prf: {} },
    { appid: 'https://github.com/app-id.json', largeBlob: { read: true } },
    { appid: 7 },
    { appid: { not: 'text' } },
    'prf',
    7,
    true,
  ];
  for (const extensions of left) {
    const page = loadPage();
    await page.credentials.get(publicKey({ extensions }));
    assert.equal(page.relay.requests.length, 0, JSON.stringify(extensions));
    assert.equal(page.browser.calls.length, 1, JSON.stringify(extensions));
  }
  const served = [
    undefined,
    null,
    {},
    { uvm: true },
    { credProps: true },
    { uvm: true, credProps: true },
    { prf: undefined },
    { appid: 'https://github.com/app-id.json' },
    { appid: '' },
  ];
  for (const extensions of served) {
    const page = loadPage();
    page.credentials.get(publicKey({ extensions }));
    assert.equal(page.relay.requests.length, 1, JSON.stringify(extensions));
    assert.equal(page.browser.calls.length, 0, JSON.stringify(extensions));
  }
});

test('an extension input is not sent to kpa, and its output is what WebAuthn gives for kpa\'s: nothing, or `appid: false`', async () => {
  const outputs = [
    [undefined, {}],
    [{}, {}],
    [{ uvm: true, credProps: true }, {}],
    [{ appid: 'https://github.com/app-id.json' }, { appid: false }],
    [{ appid: 'https://github.com/app-id.json', uvm: true }, { appid: false }],
  ];
  for (const [extensions, expected] of outputs) {
    const page = loadPage();
    const pending = page.credentials.get(publicKey({ extensions }));
    assert.equal(JSON.stringify(page.relay.requests[0]).includes('app-id'), false, 'the input stays in the page');
    assert.equal('extensions' in page.relay.requests[0], false);
    page.relay.answer({ outcome: 'signed', assertion: ASSERTION });
    const credential = await pending;
    assert.deepEqual(JSON.parse(JSON.stringify(credential.getClientExtensionResults())), expected);
    assert.deepEqual(JSON.parse(JSON.stringify(credential.toJSON().clientExtensionResults)), expected);
    // The object is the caller's own each time.
    const first = credential.getClientExtensionResults();
    first.added = true;
    assert.deepEqual(JSON.parse(JSON.stringify(credential.getClientExtensionResults())), expected);
  }
});

test('the site\'s id goes exactly as the page gave it, and is left out when the page gave none', async () => {
  for (const rpId of ['GitHub.com', 'github.com.', 'gist.github.com', ' github.com', 'github.com:443', 'bücher.example', '']) {
    const page = loadPage();
    page.credentials.get(publicKey({ rpId }));
    assert.equal(page.relay.requests[0].rpId, rpId);
    assert.equal(page.browser.calls.length, 0);
  }
  const page = loadPage();
  page.credentials.get(publicKey({ rpId: undefined }));
  assert.equal('rpId' in page.relay.requests[0], false);
});

test('options of a shape the browser would read another way are the browser\'s own, to refuse or serve', async () => {
  const shared = new SharedArrayBuffer(4);
  const cases = {
    'no challenge': { publicKey: {} },
    'a challenge that is text': publicKey({ challenge: 'abc' }),
    'a challenge that is a plain array': publicKey({ challenge: [1, 2, 3] }),
    'a challenge in a shared buffer': publicKey({ challenge: new Uint8Array(shared) }),
    'a site\'s id that isn\'t text': publicKey({ rpId: 7 }),
    'a null site\'s id': publicKey({ rpId: null }),
    'an allow list that isn\'t a list': publicKey({ allowCredentials: 'x' }),
    'an allowed credential that is no object': publicKey({ allowCredentials: ['x'] }),
    'an allowed credential of another type': publicKey({ allowCredentials: [{ type: 'password', id: new Uint8Array(1) }] }),
    'an allowed credential with no id': publicKey({ allowCredentials: [{ type: 'public-key' }] }),
    'an allowed credential whose id is text': publicKey({ allowCredentials: [{ type: 'public-key', id: 'abc' }] }),
    'a timeout that is text': publicKey({ timeout: '60000' }),
    'a negative timeout': publicKey({ timeout: -1 }),
    'a timeout that is no number': publicKey({ timeout: NaN }),
    'an infinite timeout': publicKey({ timeout: Infinity }),
    'a signal that isn\'t one': { ...publicKey(), signal: {} },
    'a null signal': { ...publicKey(), signal: null },
    'more than the request can carry': publicKey({ challenge: new Uint8Array(40 * 1024) }),
    'ids that together are more than it can carry': publicKey({
      allowCredentials: Array.from({ length: 100 }, () => ({ type: 'public-key', id: new Uint8Array(512) })),
    }),
  };
  for (const [what, options] of Object.entries(cases)) {
    const page = loadPage();
    await page.credentials.get(options);
    assert.equal(page.relay.requests.length, 0, what);
    assert.equal(page.browser.calls.length, 1, what);
    assert.equal(page.browser.calls[0].args[0], options, what);
  }
});

test('options whose getters throw are the browser\'s own, and are read once', async () => {
  const page = loadPage();
  const options = {
    get publicKey() {
      throw new Error('a getter that throws');
    },
  };
  await page.credentials.get(options);
  assert.equal(page.browser.calls.length, 1);

  const reads = [];
  const counted = {
    publicKey: {
      get challenge() {
        reads.push('challenge');
        return challenge();
      },
      get rpId() {
        reads.push('rpId');
        return 'github.com';
      },
      get allowCredentials() {
        reads.push('allowCredentials');
        return [];
      },
      get timeout() {
        reads.push('timeout');
        return 30000;
      },
    },
  };
  page.credentials.get(counted);
  assert.deepEqual(reads.sort(), ['allowCredentials', 'challenge', 'rpId', 'timeout']);
});

test('an assertion from kpa is the credential a browser would give', async () => {
  const page = loadPage();
  const pending = page.credentials.get(publicKey());
  page.relay.answer({ outcome: 'signed', assertion: ASSERTION });
  const credential = await pending;

  assert.equal(credential instanceof page.PublicKeyCredential, true);
  assert.equal(credential.response instanceof page.AuthenticatorAssertionResponse, true);
  assert.equal(credential.id, 'Y3JlZA');
  assert.equal(credential.type, 'public-key');
  assert.equal(credential.authenticatorAttachment, 'platform');
  assert.equal(Object.prototype.toString.call(credential.rawId), '[object ArrayBuffer]');
  assert.equal(text(credential.rawId), 'cred');
  assert.equal(text(credential.response.clientDataJSON), '{"type":"webauthn.get"}');
  assert.deepEqual(bytes(credential.response.authenticatorData), [0, 1, 2, 3]);
  assert.equal(text(credential.response.signature), 'sig');
  assert.equal(text(credential.response.userHandle), 'user');
  assert.deepEqual(JSON.parse(JSON.stringify(credential.getClientExtensionResults())), {});
  assert.equal(credential.rawId, credential.rawId, 'the same buffer each time');
  assert.equal(page.browser.calls.length, 0);
  assert.deepEqual(Object.keys(credential), [], 'no own property to list, as for the browser\'s');
});

test('its JSON form is the one WebAuthn gives', async () => {
  const page = loadPage();
  const pending = page.credentials.get(publicKey());
  page.relay.answer({ outcome: 'signed', assertion: ASSERTION });
  const credential = await pending;
  assert.deepEqual(JSON.parse(JSON.stringify(credential.toJSON())), {
    id: 'Y3JlZA',
    rawId: 'Y3JlZA',
    response: {
      clientDataJSON: ASSERTION.client_data,
      authenticatorData: ASSERTION.authenticator_data,
      signature: ASSERTION.signature,
      userHandle: ASSERTION.user_handle,
    },
    authenticatorAttachment: 'platform',
    clientExtensionResults: {},
    type: 'public-key',
  });
});

test('a passkey with no user handle gives none: null, and no `userHandle` in its JSON', async () => {
  const page = loadPage();
  const pending = page.credentials.get(publicKey());
  page.relay.answer({ outcome: 'signed', assertion: { ...ASSERTION, user_handle: '' } });
  const credential = await pending;
  assert.equal(credential.response.userHandle, null);
  assert.equal('userHandle' in credential.toJSON().response, false);
});

test('an assertion that isn\'t well formed is left to the browser, once the page has the focus', async () => {
  for (const assertion of [
    { ...ASSERTION, signature: 'not base64url!' },
    { ...ASSERTION, credential_id: 'a' },
    { ...ASSERTION, client_data: 7 },
    { ...ASSERTION, authenticator_data: 'AA==' },
  ]) {
    const page = loadPage();
    const pending = page.credentials.get(publicKey());
    page.relay.answer({ outcome: 'signed', assertion });
    assert.equal(await pending, 'the browser\'s own', JSON.stringify(assertion));
    assert.equal(page.browser.calls.length, 1);
  }
});

test('a refusal is a NotAllowedError, as WebAuthn gives when the user declines, and the browser is not asked', async () => {
  const page = loadPage();
  const pending = page.credentials.get(publicKey());
  page.relay.answer({ outcome: 'refused' });
  await assert.rejects(pending, (error) => error.name === 'NotAllowedError' && error instanceof DOMException);
  assert.equal(page.browser.calls.length, 0);
  assert.equal(page.timers(), 0);
});

test('anything else from kpa leaves the request to the browser, with what the page gave', async () => {
  for (const answer of [{ outcome: 'browser' }, {}, { outcome: 'signed' }, { outcome: 'unheard-of' }]) {
    const page = loadPage();
    const options = publicKey();
    const pending = page.credentials.get(options);
    page.relay.answer(answer);
    assert.equal(await pending, 'the browser\'s own', JSON.stringify(answer));
    assert.equal(page.browser.calls.length, 1);
    assert.equal(page.browser.calls[0].self, page.credentials);
    assert.equal(page.browser.calls[0].args[0], options);
  }
});

test('a relay that takes nothing leaves the request to the browser at once, with no wait for the focus', async () => {
  const page = loadPage({ focused: false });
  page.relay.taking = false;
  assert.equal(await page.credentials.get(publicKey()), 'the browser\'s own');
  assert.equal(page.browser.calls.length, 1);
});

test('after kpa had the request, the browser\'s own `get` waits for the page to have the focus back', async () => {
  const page = loadPage();
  const pending = page.credentials.get(publicKey());
  // kpa's prompt takes the focus.
  page.lose();
  page.relay.answer({ outcome: 'browser' });
  await settle();
  assert.equal(page.browser.calls.length, 0, 'the prompt has the focus');
  assert.deepEqual(await stateOf(pending), {});
  page.focus();
  assert.equal(await pending, 'the browser\'s own');
  assert.equal(page.browser.calls.length, 1);
});

test('a focus the page doesn\'t have yet isn\'t one: only the window\'s own `focus` with the focus held ends the wait', async () => {
  const page = loadPage();
  const pending = page.credentials.get(publicKey());
  page.lose();
  page.relay.answer({ outcome: 'browser' });
  await settle();
  page.window.dispatchEvent(new Event('focus'));
  await settle();
  assert.equal(page.browser.calls.length, 0);
  page.focus();
  await pending;
  assert.equal(page.browser.calls.length, 1);
});

test('a page that didn\'t have the focus when it asked isn\'t made to wait for it: the browser says what it thinks', async () => {
  const page = loadPage({ focused: false });
  const pending = page.credentials.get(publicKey());
  page.relay.answer({ outcome: 'browser' });
  assert.equal(await pending, 'the browser\'s own');
  assert.equal(page.browser.calls.length, 1);
});

test('the wait for the focus is bounded: five seconds, and the browser has the request', async () => {
  const page = loadPage();
  const pending = page.credentials.get(publicKey({ timeout: 600000 }));
  page.lose();
  page.relay.answer({ outcome: 'browser' });
  await page.advance(4999);
  assert.equal(page.browser.calls.length, 0);
  await page.advance(1);
  assert.equal(await pending, 'the browser\'s own');
  assert.equal(page.browser.calls.length, 1);
  assert.equal(page.timers(), 0, 'no timer of the script\'s is left');
  // The focus that comes after is nobody's.
  page.focus();
  assert.equal(page.browser.calls.length, 1);
});

test('the browser\'s own `get` is called once, however many answers come', async () => {
  const page = loadPage();
  const pending = page.credentials.get(publicKey());
  page.relay.answer({ outcome: 'browser' });
  page.relay.answer({ outcome: 'browser' });
  page.relay.answer({ outcome: 'signed', assertion: ASSERTION });
  await pending;
  assert.equal(page.browser.calls.length, 1);
});

test('an answer for another request, or in no form, is not this one\'s', async () => {
  const page = loadPage();
  const pending = page.credentials.get(publicKey());
  page.relay.answer({ outcome: 'signed', assertion: ASSERTION }, 99);
  for (const detail of ['x', 'null', '7', '"signed"', '{}']) {
    page.window.dispatchEvent(new CustomEvent(ANSWER, { detail }));
  }
  assert.deepEqual(await stateOf(pending), {});
  assert.equal(page.browser.calls.length, 0);
});

test('requests are numbered, and each is answered by its own number', async () => {
  const page = loadPage();
  const first = page.credentials.get(publicKey());
  const second = page.credentials.get(publicKey());
  assert.deepEqual(page.relay.requests.map((request) => request.id), [1, 2]);
  page.relay.answer({ outcome: 'refused' }, 2);
  await assert.rejects(second, { name: 'NotAllowedError' });
  assert.deepEqual(await stateOf(first), {});
  page.relay.answer({ outcome: 'signed', assertion: ASSERTION }, 1);
  assert.equal((await first).id, 'Y3JlZA');
});

test('the page\'s signal aborting ends the request with its reason, tells the relay, and never calls the browser', async () => {
  const page = loadPage();
  const controller = new AbortController();
  const pending = page.credentials.get({ ...publicKey(), signal: controller.signal });
  controller.abort();
  await assert.rejects(pending, (error) => error.name === 'AbortError');
  assert.deepEqual(page.relay.cancels, [{ id: 1 }]);
  assert.equal(page.browser.calls.length, 0);
  // An answer that comes late is nobody's.
  page.relay.answer({ outcome: 'signed', assertion: ASSERTION });
  await settle();
  assert.equal(page.browser.calls.length, 0);
});

test('an abort with a reason of the page\'s own is rejected with that reason', async () => {
  const page = loadPage();
  const controller = new AbortController();
  const pending = page.credentials.get({ ...publicKey(), signal: controller.signal });
  const reason = new Error('the page changed its mind');
  controller.abort(reason);
  await assert.rejects(pending, (error) => error === reason);
});

test('a signal already aborted rejects at once, asking no one', async () => {
  const page = loadPage();
  const controller = new AbortController();
  controller.abort();
  await assert.rejects(page.credentials.get({ ...publicKey(), signal: controller.signal }), { name: 'AbortError' });
  assert.equal(page.relay.requests.length, 0);
  assert.equal(page.browser.calls.length, 0);
});

test('an abort while the request waits for the focus ends it too, and the browser is not called', async () => {
  const page = loadPage();
  const controller = new AbortController();
  const pending = page.credentials.get({ ...publicKey(), signal: controller.signal });
  page.lose();
  page.relay.answer({ outcome: 'browser' });
  await settle();
  controller.abort();
  await assert.rejects(pending, { name: 'AbortError' });
  page.focus();
  await settle();
  assert.equal(page.browser.calls.length, 0);
});

test('once the browser has the request the signal is its own: nothing of the script\'s listens to it', async () => {
  const page = loadPage();
  const controller = new AbortController();
  const pending = page.credentials.get({ ...publicKey(), signal: controller.signal });
  page.relay.answer({ outcome: 'browser' });
  await pending;
  const cancels = page.relay.cancels.length;
  controller.abort();
  await settle();
  assert.equal(page.relay.cancels.length, cancels);
});

test('the page\'s timeout ends the request with a NotAllowedError and tells the relay', async () => {
  const page = loadPage();
  const pending = page.credentials.get(publicKey({ timeout: 60000 }));
  await page.advance(59999);
  assert.deepEqual(await stateOf(pending), {});
  await page.advance(1);
  await assert.rejects(pending, { name: 'NotAllowedError' });
  assert.deepEqual(page.relay.cancels, [{ id: 1 }]);
  assert.equal(page.browser.calls.length, 0);
  assert.equal(page.timers(), 0);
});

test('a timeout is kept between ten seconds and ten minutes, as a browser keeps it', async () => {
  const short = loadPage();
  const first = short.credentials.get(publicKey({ timeout: 100 }));
  await short.advance(9999);
  assert.deepEqual(await stateOf(first), {});
  await short.advance(1);
  await assert.rejects(first, { name: 'NotAllowedError' });

  const long = loadPage();
  const second = long.credentials.get(publicKey({ timeout: 24 * 3600 * 1000 }));
  await long.advance(10 * 60 * 1000 - 1);
  assert.deepEqual(await stateOf(second), {});
  await long.advance(1);
  await assert.rejects(second, { name: 'NotAllowedError' });
});

test('an answer ends the timeout, and with none given there is no timer at all', async () => {
  const page = loadPage();
  const pending = page.credentials.get(publicKey({ timeout: 30000 }));
  assert.equal(page.timers(), 1);
  page.relay.answer({ outcome: 'signed', assertion: ASSERTION });
  await pending;
  assert.equal(page.timers(), 0);

  const untimed = loadPage();
  untimed.credentials.get(publicKey());
  assert.equal(untimed.timers(), 0);
});

test('what the page does to the globals it uses after the script has run changes nothing for it', async () => {
  const page = loadPage();
  // The script keeps the page's own functions as they were when it ran.
  page.window.addEventListener = () => { throw new Error('tampered'); };
  page.window.dispatchEvent = () => { throw new Error('tampered'); };
  const pending = page.credentials.get(publicKey());
  page.relay.answer({ outcome: 'signed', assertion: ASSERTION });
  assert.equal((await pending).id, 'Y3JlZA');
});

test('the events carry JSON text and nothing else', async () => {
  const page = loadPage();
  const seen = [];
  for (const name of [REQUEST, CANCEL]) {
    page.window.addEventListener(name, (event) => seen.push(typeof event.detail));
  }
  const controller = new AbortController();
  const pending = page.credentials.get({ ...publicKey(), signal: controller.signal });
  controller.abort();
  await assert.rejects(pending, { name: 'AbortError' });
  assert.deepEqual(seen, ['string', 'string']);
});

// A page that waits for a passkey: a conditional `get`.

const conditional = (extra = {}, more = {}) => ({ ...publicKey(extra), mediation: 'conditional', ...more });

// The browser's own request for it stays pending until the test settles it, or
// its signal aborts, as a conditional `get` does.
function holdBrowser(page) {
  const held = { signals: [] };
  page.browser.answer = () => new Promise((resolve, reject) => {
    const { signal } = page.browser.calls.at(-1).args[0];
    held.signals.push(signal);
    held.resolve = resolve;
    held.reject = reject;
    signal.addEventListener('abort', () => reject(signal.reason));
  });
  return held;
}

test('a page that waits has the browser\'s own request at once, as it asked, and kpa is offered the same one', async () => {
  const page = loadPage({ focused: false });
  const held = holdBrowser(page);
  const options = conditional({ rpId: 'github.com', allowCredentials: [{ type: 'public-key', id: new Uint8Array([1, 2, 3]) }] });

  const pending = page.credentials.get(options);

  assert.equal(page.browser.calls.length, 1, 'called once, with no wait for the focus');
  assert.equal(page.browser.calls[0].self, page.credentials);
  assert.equal(page.browser.calls[0].args.length, 1);
  assert.deepEqual(page.relay.requests, [], 'kpa is offered it a task later');
  await page.advance(0);
  assert.deepEqual(page.relay.requests, [{
    id: 1,
    challenge: 'AQID',
    allow: ['AQID'],
    rpId: 'github.com',
    waiting: true,
  }]);
  assert.deepEqual(await stateOf(pending), {});
  assert.equal(held.signals[0].aborted, false);
  assert.deepEqual(page.relay.cancels, []);
});

test('the request the browser gets inherits the page\'s options, with the script\'s own signal as its one own property', async () => {
  const page = loadPage();
  holdBrowser(page);
  const controller = new AbortController();
  const options = conditional({}, { signal: controller.signal });

  page.credentials.get(options);

  const [given] = page.browser.calls[0].args;
  assert.notEqual(given, options);
  assert.equal(Object.getPrototypeOf(given), options);
  assert.deepEqual(Object.keys(given), ['signal']);
  assert.equal(given.publicKey, options.publicKey);
  assert.equal(given.mediation, 'conditional');
  assert.notEqual(given.signal, controller.signal, 'ours, not the page\'s');
  // The page's own are as it left them.
  assert.equal(options.signal, controller.signal);
  assert.equal(controller.signal.aborted, false);
  assert.deepEqual(Object.keys(options).sort(), ['mediation', 'publicKey', 'signal']);
});

test('the options of a page that waits are read once by the script, whatever else the browser reads', async () => {
  const page = loadPage();
  holdBrowser(page);
  const reads = [];
  const read = (name, value) => ({
    get [name]() {
      reads.push(name);
      return value;
    },
  });
  page.credentials.get({
    mediation: 'conditional',
    publicKey: {
      ...read('challenge', challenge()),
      ...read('rpId', 'github.com'),
      ...read('allowCredentials', []),
      ...read('timeout', 30000),
    },
  });
  assert.deepEqual(reads.sort(), ['allowCredentials', 'challenge', 'rpId', 'timeout']);
});

test('an assertion from kpa settles the promise with the credential, and ends the browser\'s request and kpa\'s', async () => {
  const page = loadPage();
  const held = holdBrowser(page);
  const pending = page.credentials.get(conditional());
  await page.advance(0);

  page.relay.answer({ outcome: 'signed', assertion: ASSERTION });
  const credential = await pending;

  assert.equal(credential instanceof page.PublicKeyCredential, true);
  assert.equal(credential.id, 'Y3JlZA');
  assert.equal(text(credential.response.signature), 'sig');
  assert.equal(held.signals[0].aborted, true, 'the browser\'s request is ended');
  assert.deepEqual(page.relay.cancels, [{ id: 1 }]);
  assert.equal(page.browser.calls.length, 1);
  // What comes after is nobody\'s.
  held.resolve({ id: 'the browser\'s' });
  page.relay.answer({ outcome: 'signed', assertion: ASSERTION });
  await settle();
  assert.deepEqual(page.relay.cancels, [{ id: 1 }]);
});

test('the browser answering first is the page\'s answer, as it gives it, and kpa\'s request is ended', async () => {
  const credential = { id: 'the browser\'s' };
  const error = new DOMException('no', 'NotAllowedError');
  for (const [settle_, check] of [
    [(held) => held.resolve(credential), async (pending) => assert.equal(await pending, credential)],
    [(held) => held.reject(error), (pending) => assert.rejects(pending, (caught) => caught === error)],
  ]) {
    const page = loadPage();
    const held = holdBrowser(page);
    const pending = page.credentials.get(conditional());
    await page.advance(0);

    settle_(held);
    await check(pending);

    assert.deepEqual(page.relay.cancels, [{ id: 1 }]);
    assert.equal(held.signals[0].aborted, true, 'nothing of the browser\'s is left up');
    // A late assertion changes nothing.
    page.relay.answer({ outcome: 'signed', assertion: ASSERTION });
    await settle();
    assert.deepEqual(page.relay.cancels, [{ id: 1 }]);
  }
});

test('the page\'s signal aborting rejects with its reason, ends both requests, and the browser is not called again', async () => {
  const page = loadPage();
  const held = holdBrowser(page);
  const controller = new AbortController();
  const pending = page.credentials.get(conditional({}, { signal: controller.signal }));
  await page.advance(0);
  const reason = new Error('the page changed its mind');

  controller.abort(reason);

  await assert.rejects(pending, (error) => error === reason);
  assert.equal(held.signals[0].aborted, true);
  assert.deepEqual(page.relay.cancels, [{ id: 1 }]);
  assert.equal(page.browser.calls.length, 1);
  page.relay.answer({ outcome: 'signed', assertion: ASSERTION });
  await settle();
  assert.deepEqual(page.relay.cancels, [{ id: 1 }]);

  const plain = loadPage();
  holdBrowser(plain);
  const other = new AbortController();
  const aborted = plain.credentials.get(conditional({}, { signal: other.signal }));
  await plain.advance(0);
  other.abort();
  await assert.rejects(aborted, { name: 'AbortError' });
});

test('a signal already aborted rejects at once, calling and asking no one', async () => {
  const page = loadPage();
  const controller = new AbortController();
  controller.abort();
  await assert.rejects(page.credentials.get(conditional({}, { signal: controller.signal })), { name: 'AbortError' });
  assert.equal(page.browser.calls.length, 0);
  assert.equal(page.relay.requests.length, 0);
});

test('the page\'s timeout is not used: there is no timer, and the request waits', async () => {
  const page = loadPage();
  holdBrowser(page);
  const pending = page.credentials.get(conditional({ timeout: 1000 }));
  await page.advance(0);
  assert.equal(page.timers(), 0);
  await page.advance(24 * 3600 * 1000);
  assert.deepEqual(await stateOf(pending), {});
  assert.deepEqual(page.relay.cancels, []);
});

test('a browser that throws for the request rejects the promise, and kpa is not asked', async () => {
  const page = loadPage();
  const error = new TypeError('Illegal invocation');
  page.browser.answer = () => {
    throw error;
  };
  await assert.rejects(page.credentials.get(conditional()), (caught) => caught === error);
  assert.equal(page.relay.requests.length, 0);
  assert.deepEqual(page.relay.cancels, []);
});

test('nothing of kpa\'s but an assertion settles it: a refusal or anything else leaves the page with the browser\'s request', async () => {
  const answers = [
    { outcome: 'refused' },
    { outcome: 'browser' },
    {},
    { outcome: 'signed' },
    { outcome: 'signed', assertion: { ...ASSERTION, signature: 'not base64url!' } },
    { outcome: 'signed', assertion: { ...ASSERTION, credential_id: 'a' } },
    { outcome: 'unheard-of' },
  ];
  for (const answer of answers) {
    const page = loadPage();
    const held = holdBrowser(page);
    const pending = page.credentials.get(conditional());
    await page.advance(0);

    page.relay.answer(answer);

    assert.deepEqual(await stateOf(pending), {}, JSON.stringify(answer));
    assert.equal(held.signals[0].aborted, false, JSON.stringify(answer));
    assert.deepEqual(page.relay.cancels, [], JSON.stringify(answer));
    // The browser still has it.
    held.resolve('the browser\'s own');
    assert.equal(await pending, 'the browser\'s own');
  }
});

test('an answer for another request, or in no form, is not a page that waits\'s', async () => {
  const page = loadPage();
  holdBrowser(page);
  const pending = page.credentials.get(conditional());
  await page.advance(0);
  page.relay.answer({ outcome: 'signed', assertion: ASSERTION }, 99);
  for (const detail of ['x', 'null', '7', '"signed"', '{}']) {
    page.window.dispatchEvent(new CustomEvent(ANSWER, { detail }));
  }
  assert.deepEqual(await stateOf(pending), {});
  assert.deepEqual(page.relay.cancels, []);
});

test('the three ends settle the promise once, whichever comes first or together', async () => {
  const page = loadPage();
  const held = holdBrowser(page);
  const controller = new AbortController();
  const pending = page.credentials.get(conditional({}, { signal: controller.signal }));
  await page.advance(0);

  page.relay.answer({ outcome: 'signed', assertion: ASSERTION });
  controller.abort();
  held.resolve({ id: 'the browser\'s' });
  held.reject(new Error('late'));

  assert.equal((await pending).id, 'Y3JlZA');
  assert.deepEqual(page.relay.cancels, [{ id: 1 }]);
});

test('a page that waits and a button\'s request are numbered together, and each is its own', async () => {
  const page = loadPage();
  holdBrowser(page);
  const waiting = page.credentials.get(conditional());
  await page.advance(0);
  const button = page.credentials.get(publicKey());
  assert.deepEqual(page.relay.requests.map((request) => request.id), [1, 2]);
  assert.equal('waiting' in page.relay.requests[1], false, 'a button\'s request is as it was');
  page.relay.answer({ outcome: 'signed', assertion: ASSERTION }, 2);
  assert.equal((await button).id, 'Y3JlZA');
  assert.deepEqual(await stateOf(waiting), {});
});

test('what the page asks a browser before it waits for a passkey is the browser\'s own answer', async () => {
  const page = loadPage();
  assert.equal(page.PublicKeyCredential.isConditionalMediationAvailable, page.features.isConditionalMediationAvailable);
  assert.equal(page.PublicKeyCredential.getClientCapabilities, page.features.getClientCapabilities);
});

test('a request the browser ends in the task it was made in is never offered to kpa, and no end is sent', async () => {
  const page = loadPage();
  const held = holdBrowser(page);
  const pending = page.credentials.get(conditional());
  pending.catch(() => {});

  held.reject(new DOMException('A request is already pending.', 'OperationError'));
  await settle();
  await page.advance(0);

  await assert.rejects(pending, { name: 'OperationError' });
  assert.deepEqual(page.relay.requests, []);
  assert.deepEqual(page.relay.cancels, []);
  assert.equal(page.timers(), 0, 'and the offer is not left to come');
});

test('a request the browser ends after it was offered tells the relay, which ends it with kpa', async () => {
  const page = loadPage();
  const held = holdBrowser(page);
  const pending = page.credentials.get(conditional());
  pending.catch(() => {});
  await page.advance(0);

  held.reject(new DOMException('The operation was aborted.', 'AbortError'));
  await settle();

  await assert.rejects(pending, { name: 'AbortError' });
  assert.deepEqual(page.relay.requests.length, 1);
  assert.deepEqual(page.relay.cancels, [{ id: 1 }]);
});

