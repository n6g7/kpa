// The settings page, options.js, in a fresh context with a fake page and a
// browser whose permission the test grants and takes back.

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const { test } = require('node:test');
const { plain, settle } = require('./helpers');

const SOURCE = fs.readFileSync(path.join(__dirname, '..', 'options.js'), 'utf8');
const MANIFEST = JSON.parse(fs.readFileSync(path.join(__dirname, '..', 'manifest.json'), 'utf8'));
const SITES = MANIFEST.optional_host_permissions;

function fakeEvent() {
  const listeners = [];
  return { addListener: (fn) => listeners.push(fn), fire: () => listeners.forEach((fn) => fn({ origins: SITES })) };
}

// `request` and `remove` answer from `browser.answers`: what the user says to
// the prompt, and whether a removal takes. `calls` is every permissions call,
// in order, with what it asked.
async function loadOptions({ granted = false } = {}) {
  const browser = {
    granted,
    calls: [],
    // What `request` answers: true grants, false is a user who said no, an
    // error is a browser that refused.
    onRequest: () => true,
    onRemove: () => true,
  };
  const toggle = { checked: false, listeners: {}, addEventListener(type, fn) { this.listeners[type] = fn; } };
  const status = { textContent: '' };
  const permissions = {
    onAdded: fakeEvent(),
    onRemoved: fakeEvent(),
    contains: async (asked) => {
      browser.calls.push(['contains', plain(asked)]);
      return browser.granted;
    },
    request: async (asked) => {
      browser.calls.push(['request', plain(asked)]);
      const answer = browser.onRequest();
      if (answer instanceof Error) {
        throw answer;
      }
      browser.granted = browser.granted || answer;
      return answer;
    },
    remove: async (asked) => {
      browser.calls.push(['remove', plain(asked)]);
      const answer = browser.onRemove();
      if (answer instanceof Error) {
        throw answer;
      }
      browser.granted = browser.granted && !answer;
      return answer;
    },
  };
  // No `runtime.sendMessage`: the page talks to the background through the
  // permission and nothing else, and a call to it would be an error.
  const chrome = { permissions };
  const document = { getElementById: (id) => ({ badge: toggle, status }[id]) };
  vm.runInNewContext(SOURCE, { chrome, document }, { filename: 'options.js' });
  await settle();
  return {
    browser,
    status,
    permissions,
    shown: () => toggle.checked,
    // The user clicks the box: it flips, then the page's handler runs, and
    // what the page has done in the click's own turn is what `calls` holds
    // when this returns.
    click() {
      toggle.checked = !toggle.checked;
      toggle.listeners.click();
      return plain(browser.calls.filter(([name]) => name !== 'contains').map(([name]) => name));
    },
  };
}

test('it shows what the browser says is granted, asking about the manifest\'s optional hosts', async () => {
  assert.deepEqual(SITES, ['http://*/*', 'https://*/*']);
  for (const granted of [false, true]) {
    const page = await loadOptions({ granted });
    assert.equal(page.shown(), granted);
    assert.deepEqual(page.browser.calls, [['contains', { origins: SITES }]]);
  }
});

test('turning it on asks for the permission in the click\'s own turn, and shows it granted', async () => {
  const page = await loadOptions();
  assert.deepEqual(page.click(), ['request'], 'asked before anything was awaited');
  await settle();
  assert.deepEqual(page.browser.calls.at(-2), ['request', { origins: SITES }]);
  assert.equal(page.shown(), true);
  assert.equal(page.status.textContent, '');
});

test('a user who says no to the prompt leaves it off', async () => {
  const page = await loadOptions();
  page.browser.onRequest = () => false;
  page.click();
  await settle();
  assert.equal(page.shown(), false);
  assert.equal(page.browser.granted, false);
  assert.equal(page.status.textContent, '');
});

test('a browser that refuses the request leaves it off and says so', async () => {
  const page = await loadOptions();
  page.browser.onRequest = () => new Error('This function must be called during a user gesture');
  page.click();
  await settle();
  assert.equal(page.shown(), false);
  assert.match(page.status.textContent, /refused: This function must be called during a user gesture/);
  // The next try starts clean.
  page.browser.onRequest = () => true;
  page.click();
  await settle();
  assert.equal(page.status.textContent, '');
  assert.equal(page.shown(), true);
});

test('turning it off takes the permission back', async () => {
  const page = await loadOptions({ granted: true });
  assert.deepEqual(page.click(), ['remove']);
  await settle();
  assert.deepEqual(page.browser.calls.at(-2), ['remove', { origins: SITES }]);
  assert.equal(page.shown(), false);
  assert.equal(page.browser.granted, false);
});

test('a permission the browser won\'t take back is shown as still on', async () => {
  const page = await loadOptions({ granted: true });
  page.browser.onRemove = () => false;
  page.click();
  await settle();
  assert.equal(page.shown(), true);

  page.browser.onRemove = () => new Error('You cannot remove required permissions.');
  page.click();
  await settle();
  assert.equal(page.shown(), true);
  assert.match(page.status.textContent, /refused: You cannot remove required permissions/);
});

test('a change made in the browser\'s own settings shows without reloading the page', async () => {
  const page = await loadOptions({ granted: true });
  page.browser.granted = false;
  page.permissions.onRemoved.fire();
  await settle();
  assert.equal(page.shown(), false);

  page.browser.granted = true;
  page.permissions.onAdded.fire();
  await settle();
  assert.equal(page.shown(), true);
});

test('a browser that can\'t say shows it off', async () => {
  const page = await loadOptions();
  page.permissions.contains = async () => {
    throw new Error('not available');
  };
  page.browser.granted = true;
  page.permissions.onAdded.fire();
  await settle();
  assert.equal(page.shown(), false);
});
