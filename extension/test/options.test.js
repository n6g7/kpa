// The settings page, options.js, in a fresh context with a fake page and a
// browser whose permission the test grants and takes back, and whose local
// storage holds the badge's setting.

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const { test } = require('node:test');
const { loadBackground, plain, settle } = require('./helpers');

const SOURCE = fs.readFileSync(path.join(__dirname, '..', 'options.js'), 'utf8');
const MANIFEST = JSON.parse(fs.readFileSync(path.join(__dirname, '..', 'manifest.json'), 'utf8'));
const SITES = MANIFEST.optional_host_permissions;

function fakeEvent() {
  const listeners = [];
  return { addListener: (fn) => listeners.push(fn), fire: () => listeners.forEach((fn) => fn({ origins: SITES })) };
}

// `request` and `remove` answer from `browser.onRequest` and `browser.onRemove`:
// what the user says to the prompt, and whether a removal takes. `calls` is
// every permissions and storage call, in order, with what it asked or stored;
// `stored` is the local storage's `badge`, which is not there until something
// stores it.
async function loadOptions({ granted = false, stored } = {}) {
  const browser = {
    granted,
    stored,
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
  const local = {
    get: async (key) => {
      browser.calls.push(['load', key]);
      return browser.stored === undefined ? {} : { [key]: browser.stored };
    },
    set: async (items) => {
      browser.calls.push(['store', plain(items)]);
      browser.stored = items.badge;
    },
  };
  // No `runtime.sendMessage`, and no `storage.onChanged`: the page talks to the
  // background through the permission and the stored setting and nothing else,
  // and a call to either would be an error. A switch that followed the storage
  // would also flip back to off while the browser's prompt is open.
  const chrome = { permissions, storage: { local } };
  const document = { getElementById: (id) => ({ badge: toggle, status }[id]) };
  vm.runInNewContext(SOURCE, { chrome, document }, { filename: 'options.js' });
  await settle();
  return {
    browser,
    status,
    permissions,
    storage: local,
    shown: () => toggle.checked,
    // The user clicks the box: it flips, then the page's handler runs, and
    // what the page has done in the click's own turn is what `calls` holds
    // when this returns.
    click() {
      toggle.checked = !toggle.checked;
      toggle.listeners.click();
      return plain(browser.calls.filter(([name]) => name !== 'contains' && name !== 'load').map(([name]) => name));
    },
    // What the page stored, in order.
    stores: () => browser.calls.filter(([name]) => name === 'store').map(([, items]) => items),
  };
}

test('it shows the badge as on while its setting is on and the permission is held, asking about the manifest\'s optional hosts', async () => {
  assert.deepEqual(SITES, ['http://*/*', 'https://*/*']);
  // A setting never stored counts as on.
  for (const stored of [undefined, true, false]) {
    for (const granted of [false, true]) {
      const page = await loadOptions({ granted, stored });
      assert.equal(page.shown(), stored !== false && granted, `stored ${stored}, granted ${granted}`);
      assert.deepEqual(page.stores(), [], 'showing stores nothing');
      // A setting that is off needs no question to the browser.
      assert.deepEqual(
        page.browser.calls.filter(([name]) => name === 'contains'),
        stored === false ? [] : [['contains', { origins: SITES }]],
      );
    }
  }
});

test('the switch shows what the background runs, whatever was stored and granted', async () => {
  for (const stored of [undefined, true, false]) {
    for (const granted of [false, true]) {
      const page = await loadOptions({ granted, stored });
      const background = loadBackground({});
      background.chrome.granted = granted;
      if (stored !== undefined) {
        background.chrome.settings.badge = stored;
      }
      background.chrome.runtime.onStartup.fire();
      await settle();
      assert.equal(page.shown(), background.chrome.registered.length === 1, `stored ${stored}, granted ${granted}`);
    }
  }
});

test('turning it on stores the setting, then asks for the permission, both in the click\'s own turn', async () => {
  const page = await loadOptions();
  assert.deepEqual(page.click(), ['store', 'request'], 'both asked before anything was awaited');
  assert.deepEqual(page.stores(), [{ badge: true }]);
  await settle();
  assert.deepEqual(page.browser.calls.filter(([name]) => name === 'request'), [['request', { origins: SITES }]]);
  assert.deepEqual(page.stores(), [{ badge: true }]);
  assert.equal(page.shown(), true);
  assert.equal(page.status.textContent, '');
});

test('turning it on with the permission held stores the setting and shows it on', async () => {
  const page = await loadOptions({ granted: true, stored: false });
  assert.equal(page.shown(), false);
  page.click();
  await settle();
  assert.deepEqual(page.stores(), [{ badge: true }]);
  assert.equal(page.shown(), true);
});

test('a user who says no to the prompt leaves it off, and the setting goes back to off', async () => {
  const page = await loadOptions();
  page.browser.onRequest = () => false;
  page.click();
  await settle();
  assert.equal(page.shown(), false);
  assert.equal(page.browser.granted, false);
  assert.deepEqual(page.stores(), [{ badge: true }, { badge: false }]);
  assert.equal(page.browser.stored, false);
  assert.equal(page.status.textContent, '');
});

test('a browser that refuses the request leaves it off and says so', async () => {
  const page = await loadOptions();
  page.browser.onRequest = () => new Error('This function must be called during a user gesture');
  page.click();
  await settle();
  assert.equal(page.shown(), false);
  assert.equal(page.browser.stored, false);
  assert.match(page.status.textContent, /refused: This function must be called during a user gesture/);
  // The next try starts clean.
  page.browser.onRequest = () => true;
  page.click();
  await settle();
  assert.equal(page.status.textContent, '');
  assert.equal(page.browser.stored, true);
  assert.equal(page.shown(), true);
});

test('turning it off stores the setting and takes the permission back', async () => {
  const page = await loadOptions({ granted: true });
  assert.equal(page.shown(), true, 'a setting never stored, with the permission held, is on');
  assert.deepEqual(page.click(), ['store', 'remove']);
  assert.deepEqual(page.stores(), [{ badge: false }]);
  await settle();
  assert.deepEqual(page.browser.calls.filter(([name]) => name === 'remove'), [['remove', { origins: SITES }]]);
  assert.equal(page.shown(), false);
  assert.equal(page.browser.granted, false);
  assert.deepEqual(page.stores(), [{ badge: false }]);
});

test('a permission the browser won\'t take back leaves the badge off, as the user asked', async () => {
  const page = await loadOptions({ granted: true, stored: true });
  page.browser.onRemove = () => false;
  page.click();
  await settle();
  assert.equal(page.browser.granted, true);
  assert.equal(page.browser.stored, false);
  assert.equal(page.shown(), false);
  assert.equal(page.status.textContent, '');
});

test('a browser that refuses to take the permission back says so, and leaves the badge off', async () => {
  const page = await loadOptions({ granted: true, stored: true });
  page.browser.onRemove = () => new Error('You cannot remove required permissions.');
  page.click();
  await settle();
  assert.equal(page.browser.stored, false);
  assert.equal(page.shown(), false);
  assert.match(page.status.textContent, /refused: You cannot remove required permissions/);
});

test('a change made in the browser\'s own settings shows without reloading the page', async () => {
  const page = await loadOptions({ granted: true, stored: true });
  page.browser.granted = false;
  page.permissions.onRemoved.fire();
  await settle();
  assert.equal(page.shown(), false);

  page.browser.granted = true;
  page.permissions.onAdded.fire();
  await settle();
  assert.equal(page.shown(), true);
  assert.deepEqual(page.stores(), [], 'the page only shows');
});

test('a permission granted in the browser\'s own settings shows off while the setting is off', async () => {
  const page = await loadOptions({ stored: false });
  page.browser.granted = true;
  page.permissions.onAdded.fire();
  await settle();
  assert.equal(page.shown(), false);
});

test('a browser that can\'t say shows it off', async () => {
  const page = await loadOptions({ stored: true });
  page.permissions.contains = async () => {
    throw new Error('not available');
  };
  page.browser.granted = true;
  page.permissions.onAdded.fire();
  await settle();
  assert.equal(page.shown(), false);
});

test('a storage that can\'t say shows it off', async () => {
  const page = await loadOptions({ granted: true, stored: true });
  assert.equal(page.shown(), true);
  page.storage.get = async () => {
    throw new Error('not available');
  };
  page.permissions.onAdded.fire();
  await settle();
  assert.equal(page.shown(), false);
});
