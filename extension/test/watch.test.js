// The content script, watch.js, in a fresh context that holds only what the
// test gives it: a fake document and window, a MutationObserver, timers that
// only move when the test says, and a finder whose answer the test sets.

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const { test } = require('node:test');
const { EXTENSION_ID, plain } = require('./helpers');

const SOURCE = fs.readFileSync(path.join(__dirname, '..', 'watch.js'), 'utf8');

// The constants the script documents, which the tests lean on.
const SETTLE_MS = 500;
const TELL_DELAY_MS = 100;

function fakeTarget() {
  const listeners = [];
  return {
    listeners,
    addEventListener: (type, fn, capture) => listeners.push({ type, fn, capture: Boolean(capture) }),
    removeEventListener: (type, fn, capture) => {
      const at = listeners.findIndex((l) => l.type === type && l.fn === fn && l.capture === Boolean(capture));
      if (at >= 0) {
        listeners.splice(at, 1);
      }
    },
    // An event as the browser raises it, unless the test says it isn't trusted.
    fire: (type, event = {}) => listeners.filter((l) => l.type === type).forEach((l) => l.fn({ isTrusted: true, ...event })),
  };
}

// A page with a finder that answers `looks.answer` (or throws if it is an
// error), and a clock. `cost` is how long a look takes, in milliseconds.
function loadWatch({ answer = false, cost = 0 } = {}) {
  let now = 0;
  const timers = [];
  const looks = { answer, count: 0, cost };
  const document = { ...fakeTarget(), visibilityState: 'visible' };
  const window = fakeTarget();
  const observers = [];
  const sent = [];
  const messageListeners = [];
  const chrome = {
    runtime: {
      id: EXTENSION_ID,
      sendMessage: (message) => {
        if (chrome.failToSend) {
          return chrome.failToSend();
        }
        sent.push(plain(message));
        return Promise.resolve();
      },
      onMessage: {
        addListener: (fn) => messageListeners.push(fn),
        removeListener: (fn) => messageListeners.splice(messageListeners.indexOf(fn), 1),
      },
    },
  };
  const sandbox = {
    chrome,
    document,
    window,
    performance: { now: () => now },
    setTimeout: (fn, ms) => {
      const timer = { fn, at: now + ms };
      timers.push(timer);
      return timer;
    },
    clearTimeout: (timer) => {
      const at = timers.indexOf(timer);
      if (at >= 0) {
        timers.splice(at, 1);
      }
    },
    MutationObserver: class {
      constructor(callback) {
        this.callback = callback;
        this.observed = [];
        this.disconnected = false;
        observers.push(this);
      }

      observe(target, options) {
        this.observed.push({ target, options: plain(options) });
      }

      disconnect() {
        this.disconnected = true;
      }
    },
    kpaFinder: {
      pageHasLogin: () => {
        looks.count += 1;
        now += looks.cost;
        if (looks.answer instanceof Error) {
          throw looks.answer;
        }
        return looks.answer;
      },
    },
  };
  const context = vm.createContext(sandbox);
  const start = () => vm.runInContext(SOURCE, context, { filename: 'watch.js' });
  start();
  return {
    looks,
    document,
    window,
    chrome,
    sent,
    observers,
    messageListeners,
    sandbox,
    start,
    // Time goes by; what falls due runs.
    advance(ms) {
      const until = now + ms;
      for (;;) {
        const due = timers.filter((timer) => timer.at <= until).sort((a, b) => a.at - b.at)[0];
        if (!due) {
          break;
        }
        timers.splice(timers.indexOf(due), 1);
        now = Math.max(now, due.at);
        due.fn();
      }
      now = until;
    },
    pendingTimers: () => timers.length,
    // The page changes.
    mutate: () => observers.at(-1).callback([{}]),
    // The background asks, as `from` (the extension itself by default).
    ask(message, from = EXTENSION_ID) {
      let reply;
      const kept = messageListeners.map((fn) => fn(message, { id: from }, (value) => { reply = plain(value); }));
      return { reply, kept };
    },
  };
}

test('a page with a login form tells the background once, with nothing else in the message', () => {
  const page = loadWatch({ answer: true });
  assert.deepEqual(page.sent, []);
  page.advance(TELL_DELAY_MS);
  assert.deepEqual(page.sent, [{ type: 'refresh-badge' }]);
  page.advance(60000);
  assert.deepEqual(page.sent, [{ type: 'refresh-badge' }]);
  assert.equal(page.looks.count, 1);
});

test('a page without one tells nothing, ever', () => {
  const page = loadWatch({ answer: false });
  page.advance(60000);
  assert.deepEqual(page.sent, []);
});

test('it looks when the page has changed, and tells only if the answer did', () => {
  const page = loadWatch({ answer: false });
  page.mutate();
  page.advance(SETTLE_MS);
  assert.equal(page.looks.count, 2);
  page.advance(60000);
  assert.deepEqual(page.sent, []);

  page.looks.answer = true;
  page.mutate();
  page.advance(SETTLE_MS + TELL_DELAY_MS);
  assert.deepEqual(page.sent, [{ type: 'refresh-badge' }]);

  page.mutate();
  page.advance(60000);
  assert.deepEqual(page.sent, [{ type: 'refresh-badge' }], 'the same answer isn\'t told again');

  page.looks.answer = false;
  page.mutate();
  page.advance(SETTLE_MS + TELL_DELAY_MS);
  assert.equal(page.sent.length, 2, 'a form that went is told, so the badge goes');
});

test('a burst of changes is one look, after the first of them', () => {
  const page = loadWatch({ answer: false });
  page.advance(10);
  for (let i = 0; i < 50; i++) {
    page.mutate();
    page.advance(5);
  }
  assert.equal(page.looks.count, 1, 'nothing is looked at before the wait is over');
  page.advance(SETTLE_MS);
  assert.equal(page.looks.count, 2);
  page.advance(60000);
  assert.equal(page.looks.count, 2);
});

test('looks are spaced out so that a slow page isn\'t looked at for more than a twentieth of the time', () => {
  const page = loadWatch({ answer: false, cost: 100 });
  page.mutate();
  page.advance(SETTLE_MS + 1000);
  assert.equal(page.looks.count, 1, 'a look that took 100 ms is followed by 2000 ms of quiet');
  page.advance(1000);
  assert.equal(page.looks.count, 2);
});

test('it watches nodes coming and going, and the attributes that show or hide a form', () => {
  const page = loadWatch();
  assert.equal(page.observers.length, 1);
  const [observed] = page.observers[0].observed;
  assert.equal(observed.target, page.document);
  assert.deepEqual(observed.options, {
    childList: true,
    subtree: true,
    attributes: true,
    attributeFilter: ['class', 'style', 'hidden', 'open'],
  });
});

test('a look that fails leaves the answer as it was, and the script running', () => {
  const page = loadWatch({ answer: true });
  page.advance(TELL_DELAY_MS);
  page.looks.answer = new Error('the page is in a state the finder can\'t read');
  page.mutate();
  page.advance(60000);
  assert.deepEqual(page.sent, [{ type: 'refresh-badge' }]);
  assert.deepEqual(page.ask({ type: 'has-login-form' }).reply, { present: true });

  page.looks.answer = false;
  page.mutate();
  page.advance(60000);
  assert.equal(page.sent.length, 2, 'the next look works');
});

test('a finder that throws at the start is no exception into the page', () => {
  const page = loadWatch({ answer: new Error('no finder') });
  page.advance(60000);
  assert.deepEqual(page.sent, []);
});

test('with a form, showing the tab tells again, since the databases may have changed', () => {
  const page = loadWatch({ answer: true });
  page.advance(TELL_DELAY_MS);
  page.document.fire('visibilitychange');
  page.advance(TELL_DELAY_MS);
  assert.equal(page.sent.length, 2);

  page.document.visibilityState = 'hidden';
  page.document.fire('visibilitychange');
  page.advance(1000);
  assert.equal(page.sent.length, 2, 'hiding it tells nothing');
});

test('with a form, the window getting the focus back tells again', () => {
  const page = loadWatch({ answer: true });
  page.advance(TELL_DELAY_MS);
  page.window.fire('focus');
  page.advance(TELL_DELAY_MS);
  assert.equal(page.sent.length, 2);
});

test('an event the page dispatches itself tells nothing, however often', () => {
  const page = loadWatch({ answer: true });
  page.advance(TELL_DELAY_MS);
  assert.equal(page.sent.length, 1);

  // A script's event is not `isTrusted`, and neither is one with no such
  // property.
  for (const untrusted of [{ isTrusted: false }, { isTrusted: undefined }]) {
    for (let i = 0; i < 50; i++) {
      page.window.fire('focus', untrusted);
      page.document.fire('visibilitychange', untrusted);
      page.window.fire('pageshow', { ...untrusted, persisted: true });
      page.advance(10);
    }
  }
  assert.equal(page.pendingTimers(), 0, 'nothing is waiting to tell');
  page.advance(60000);
  assert.equal(page.sent.length, 1);

  page.window.fire('focus');
  page.advance(TELL_DELAY_MS);
  assert.equal(page.sent.length, 2, 'the browser\'s own event still does');
});

test('being shown and getting the focus together tell once', () => {
  const page = loadWatch({ answer: true });
  page.advance(TELL_DELAY_MS);
  page.document.fire('visibilitychange');
  page.window.fire('focus');
  page.advance(1000);
  assert.equal(page.sent.length, 2);
});

test('without a form, being shown or focused tells nothing', () => {
  const page = loadWatch({ answer: false });
  page.document.fire('visibilitychange');
  page.window.fire('focus');
  page.window.fire('pageshow', { persisted: true });
  page.advance(60000);
  assert.deepEqual(page.sent, []);
});

test('a page the browser restores from its cache tells again; a fresh one doesn\'t', () => {
  const page = loadWatch({ answer: true });
  page.advance(TELL_DELAY_MS);
  page.window.fire('pageshow', { persisted: false });
  page.advance(1000);
  assert.equal(page.sent.length, 1);
  page.window.fire('pageshow', { persisted: true });
  page.advance(1000);
  assert.equal(page.sent.length, 2);
});

test('a frame that finishes loading is a change; other things loading are not', () => {
  const page = loadWatch({ answer: false });
  for (const tagName of ['IMG', 'SCRIPT', 'LINK']) {
    page.document.fire('load', { target: { tagName } });
  }
  page.document.fire('load', {});
  page.advance(60000);
  assert.equal(page.looks.count, 1);

  page.looks.answer = true;
  page.document.fire('load', { target: { tagName: 'IFRAME' } });
  page.advance(SETTLE_MS + TELL_DELAY_MS);
  assert.equal(page.looks.count, 2);
  assert.equal(page.sent.length, 1);
  const load = page.document.listeners.find((l) => l.type === 'load');
  assert.equal(load.capture, true, 'a frame\'s load doesn\'t bubble, so it is caught on the way down');
});

test('it answers the background\'s question with the answer it holds', () => {
  const page = loadWatch({ answer: false });
  assert.deepEqual(page.ask({ type: 'has-login-form' }).reply, { present: false });
  page.looks.answer = true;
  page.mutate();
  page.advance(SETTLE_MS);
  assert.deepEqual(page.ask({ type: 'has-login-form' }).reply, { present: true });
});

test('it answers the extension and no one else, and only what it knows', () => {
  const page = loadWatch({ answer: true });
  assert.equal(page.ask({ type: 'has-login-form' }, 'someoneelse').reply, undefined);
  assert.equal(page.ask({ type: 'has-login-form' }, null).reply, undefined);
  for (const message of [{ type: 'logins' }, { type: 'refresh-badge' }, {}, undefined, null]) {
    assert.equal(page.ask(message).reply, undefined, JSON.stringify(message));
  }
  assert.deepEqual(page.ask({ type: 'has-login-form' }).kept, [false], 'the answer is given at once');
});

test('stop ends everything it started and leaves nothing running', () => {
  const page = loadWatch({ answer: true });
  assert.ok(page.sandbox.kpaWatch);
  page.mutate();
  page.ask({ type: 'stop' });
  assert.equal(page.observers[0].disconnected, true);
  assert.equal(page.pendingTimers(), 0);
  assert.deepEqual(page.document.listeners, []);
  assert.deepEqual(page.window.listeners, []);
  assert.deepEqual(page.messageListeners, []);
  assert.equal(page.sandbox.kpaWatch, undefined);
  page.advance(60000);
  assert.deepEqual(page.sent, [], 'a tell that was waiting is dropped');
});

test('stopped, it can be started again by a script injected into the page', () => {
  const page = loadWatch({ answer: true });
  page.ask({ type: 'stop' });
  page.start();
  assert.equal(page.observers.length, 2);
  page.advance(TELL_DELAY_MS);
  assert.deepEqual(page.sent, [{ type: 'refresh-badge' }]);
  assert.equal(page.messageListeners.length, 1);
});

test('injected twice into one page, it runs once', () => {
  const page = loadWatch({ answer: true });
  page.start();
  page.start();
  assert.equal(page.observers.length, 1);
  assert.equal(page.messageListeners.length, 1);
  assert.equal(page.document.listeners.length, 2);
  page.advance(60000);
  assert.equal(page.sent.length, 1);
});

test('a background that doesn\'t answer, or can\'t be reached, is no exception and no stop', async () => {
  const page = loadWatch({ answer: true });
  page.chrome.failToSend = () => Promise.reject(new Error('Could not establish connection.'));
  page.advance(TELL_DELAY_MS);
  await new Promise((resolve) => setImmediate(resolve));
  assert.ok(page.sandbox.kpaWatch, 'still watching');
  assert.equal(page.observers[0].disconnected, false);
});

test('once the extension is gone it stops instead of throwing into the page', () => {
  const page = loadWatch({ answer: true });
  page.chrome.failToSend = () => {
    throw new Error('Extension context invalidated.');
  };
  page.advance(TELL_DELAY_MS);
  assert.equal(page.observers[0].disconnected, true);
  assert.equal(page.sandbox.kpaWatch, undefined);
});

test('it uses nothing of the page but its events and its changes', () => {
  // The document the script sees has `addEventListener`, `removeEventListener`
  // and `visibilityState`, and nothing else: anything it tried to write or
  // call on it would be an error, which the checks above would have shown.
  // What it listens to is the whole of its reach into the page.
  const page = loadWatch({ answer: true });
  assert.deepEqual(
    page.document.listeners.map((l) => [l.type, l.capture]).sort(),
    [['load', true], ['visibilitychange', false]],
  );
  assert.deepEqual(page.window.listeners.map((l) => l.type).sort(), ['focus', 'pageshow']);
  assert.deepEqual(Object.keys(page.document).sort(), ['addEventListener', 'fire', 'listeners', 'removeEventListener', 'visibilityState']);
});
