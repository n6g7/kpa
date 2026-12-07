// The settings page, options.js, in a fresh context with a fake page and a
// browser whose permission the test grants and takes back, and whose local
// storage holds the badge's setting and passkeys'.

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
// `stored` is the local storage's `badge` and `passkeys`, none of which is
// there until something stores it.
async function loadOptions({ granted = false, stored = {} } = {}) {
  const browser = {
    granted,
    stored: { ...stored },
    calls: [],
    // What `request` answers: true grants, false is a user who said no, an
    // error is a browser that refused.
    onRequest: () => true,
    onRemove: () => true,
  };
  const checkbox = (id) => ({
    id,
    checked: false,
    listeners: {},
    addEventListener(type, fn) { this.listeners[type] = fn; },
  });
  const toggles = { badge: checkbox('badge'), passkeys: checkbox('passkeys') };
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
    get: async (keys) => {
      browser.calls.push(['load', keys]);
      return Object.fromEntries(keys.filter((key) => key in browser.stored).map((key) => [key, browser.stored[key]]));
    },
    set: async (items) => {
      browser.calls.push(['store', plain(items)]);
      Object.assign(browser.stored, items);
    },
  };
  // No `runtime.sendMessage`, and no `storage.onChanged`: the page talks to the
  // background through the permission and the stored settings and nothing else,
  // and a call to either would be an error. A switch that followed the storage
  // would also flip back to off while the browser's prompt is open.
  const chrome = { permissions, storage: { local } };
  const document = { getElementById: (id) => ({ ...toggles, status }[id]) };
  vm.runInNewContext(SOURCE, { chrome, document }, { filename: 'options.js' });
  await settle();
  return {
    browser,
    status,
    permissions,
    storage: local,
    shown: (name = 'badge') => toggles[name].checked,
    // The user clicks the box: it flips, then the page's handler runs, and
    // what the page has done in the click's own turn is what `calls` holds
    // when this returns.
    click(name = 'badge') {
      const toggle = toggles[name];
      const before = browser.calls.length;
      toggle.checked = !toggle.checked;
      toggle.listeners.click();
      return plain(browser.calls.slice(before)
        .filter(([call]) => call !== 'contains' && call !== 'load')
        .map(([call]) => call));
    },
    // What the page stored, in order.
    stores: () => browser.calls.filter(([name]) => name === 'store').map(([, items]) => items),
  };
}

const storedOf = (badge, passkeys) => ({
  ...(badge !== undefined && { badge }),
  ...(passkeys !== undefined && { passkeys }),
});

test('it shows each switch as on while its setting is on and the permission is held, asking about the manifest\'s optional hosts', async () => {
  assert.deepEqual(SITES, ['http://*/*', 'https://*/*']);
  // A badge setting never stored counts as on, and a passkeys setting never
  // stored as off.
  for (const badge of [undefined, true, false]) {
    for (const passkeys of [undefined, true, false]) {
      for (const granted of [false, true]) {
        const page = await loadOptions({ granted, stored: storedOf(badge, passkeys) });
        const label = `badge ${badge}, passkeys ${passkeys}, granted ${granted}`;
        assert.equal(page.shown('badge'), badge !== false && granted, label);
        assert.equal(page.shown('passkeys'), passkeys === true && granted, label);
        assert.deepEqual(page.stores(), [], 'showing stores nothing');
        // Settings that are all off need no question to the browser.
        const wantsAnything = badge !== false || passkeys === true;
        assert.deepEqual(
          page.browser.calls.filter(([name]) => name === 'contains'),
          wantsAnything ? [['contains', { origins: SITES }]] : [],
          label,
        );
      }
    }
  }
});

test('the switches show what the background runs, whatever was stored and granted', async () => {
  for (const badge of [undefined, true, false]) {
    for (const passkeys of [undefined, true, false]) {
      for (const granted of [false, true]) {
        const stored = storedOf(badge, passkeys);
        const page = await loadOptions({ granted, stored });
        const background = loadBackground({});
        background.chrome.granted = granted;
        Object.assign(background.chrome.settings, stored);
        background.chrome.runtime.onStartup.fire();
        await settle();
        const runs = (id) => background.chrome.registered.some((script) => script.id === id);
        const label = `badge ${badge}, passkeys ${passkeys}, granted ${granted}`;
        assert.equal(page.shown('badge'), runs('kpa-watch'), label);
        assert.equal(page.shown('passkeys'), runs('kpa-passkey-page'), label);
        assert.equal(page.shown('passkeys'), runs('kpa-passkey-relay'), label);
      }
    }
  }
});

test('turning the badge on stores both settings, then asks for the permission, both in the click\'s own turn', async () => {
  const page = await loadOptions();
  assert.deepEqual(page.click(), ['store', 'request'], 'both asked before anything was awaited');
  assert.deepEqual(page.stores(), [{ badge: true, passkeys: false }]);
  await settle();
  assert.deepEqual(page.browser.calls.filter(([name]) => name === 'request'), [['request', { origins: SITES }]]);
  assert.deepEqual(page.stores(), [{ badge: true, passkeys: false }]);
  assert.equal(page.shown('badge'), true);
  assert.equal(page.shown('passkeys'), false);
  assert.equal(page.status.textContent, '');
});

test('turning passkeys on stores both settings, then asks for the permission, both in the click\'s own turn', async () => {
  const page = await loadOptions();
  assert.deepEqual(page.click('passkeys'), ['store', 'request']);
  assert.deepEqual(page.stores(), [{ passkeys: true, badge: false }]);
  await settle();
  assert.deepEqual(page.browser.calls.filter(([name]) => name === 'request'), [['request', { origins: SITES }]]);
  assert.equal(page.shown('passkeys'), true);
  assert.equal(page.shown('badge'), false);
  assert.equal(page.status.textContent, '');
});

test('a click stores the other switch as the page shows it: off, when its setting was left on after the permission was taken back', async () => {
  const page = await loadOptions({ granted: false, stored: { badge: true } });
  assert.equal(page.shown('badge'), false);
  page.click('passkeys');
  await settle();
  // Granting the permission starts what the user turned on, and not the badge,
  // which the page showed off.
  assert.deepEqual(page.stores(), [{ passkeys: true, badge: false }]);
  assert.equal(page.browser.stored.badge, false);
});

test('an install that holds the permission and stored nothing shows the badge, and a click on passkeys keeps it', async () => {
  const page = await loadOptions({ granted: true });
  assert.equal(page.shown('badge'), true);
  assert.equal(page.shown('passkeys'), false);
  page.click('passkeys');
  await settle();
  assert.deepEqual(page.stores(), [{ passkeys: true, badge: true }], 'the badge stays on, now as a setting');
  assert.equal(page.shown('badge'), true);
  assert.equal(page.shown('passkeys'), true);
});

test('both on, in either order: the permission is asked for each time and the settings are both stored', async () => {
  for (const order of [['badge', 'passkeys'], ['passkeys', 'badge']]) {
    const page = await loadOptions();
    for (const name of order) {
      assert.deepEqual(page.click(name), ['store', 'request'], order.join(', '));
      await settle();
    }
    assert.deepEqual(page.stores().at(-1), { badge: true, passkeys: true }, order.join(', '));
    assert.equal(page.shown('badge'), true);
    assert.equal(page.shown('passkeys'), true);
    assert.equal(page.browser.granted, true);
  }
});

test('with both on, turning one off stores the settings and keeps the permission, in either order', async () => {
  for (const off of ['badge', 'passkeys']) {
    const page = await loadOptions({ granted: true, stored: { badge: true, passkeys: true } });
    assert.deepEqual(page.click(off), ['store'], 'no call to give the permission back');
    await settle();
    assert.deepEqual(page.stores(), [{ badge: off !== 'badge', passkeys: off !== 'passkeys' }]);
    assert.equal(page.browser.granted, true);
    assert.equal(page.shown(off), false);
    assert.equal(page.shown(off === 'badge' ? 'passkeys' : 'badge'), true);
  }
});

test('the permission goes back when the second of two is turned off, in either order', async () => {
  for (const order of [['badge', 'passkeys'], ['passkeys', 'badge']]) {
    const page = await loadOptions({ granted: true, stored: { badge: true, passkeys: true } });
    page.click(order[0]);
    await settle();
    assert.equal(page.browser.granted, true);
    assert.deepEqual(page.click(order[1]), ['store', 'remove']);
    await settle();
    assert.deepEqual(page.browser.calls.filter(([name]) => name === 'remove'), [['remove', { origins: SITES }]]);
    assert.deepEqual(page.stores().at(-1), { badge: false, passkeys: false });
    assert.equal(page.browser.granted, false);
    assert.equal(page.shown('badge'), false);
    assert.equal(page.shown('passkeys'), false);
  }
});

test('turning on with the permission held stores the setting and shows it on', async () => {
  const page = await loadOptions({ granted: true, stored: { badge: false } });
  assert.equal(page.shown('badge'), false);
  page.click('badge');
  await settle();
  assert.deepEqual(page.stores(), [{ badge: true, passkeys: false }]);
  assert.equal(page.shown('badge'), true);
});

test('a user who says no to the prompt leaves it off, and the setting goes back to off', async () => {
  for (const name of ['badge', 'passkeys']) {
    const page = await loadOptions();
    page.browser.onRequest = () => false;
    page.click(name);
    await settle();
    assert.equal(page.shown(name), false);
    assert.equal(page.browser.granted, false);
    assert.deepEqual(page.stores(), [
      { badge: name === 'badge', passkeys: name === 'passkeys' },
      { badge: false, passkeys: false },
    ]);
    assert.deepEqual(page.browser.stored, { badge: false, passkeys: false });
    assert.equal(page.status.textContent, '');
  }
});

test('a browser that refuses the request leaves it off and says so', async () => {
  const page = await loadOptions();
  page.browser.onRequest = () => new Error('This function must be called during a user gesture');
  page.click('passkeys');
  await settle();
  assert.equal(page.shown('passkeys'), false);
  assert.equal(page.browser.stored.passkeys, false);
  assert.match(page.status.textContent, /refused: This function must be called during a user gesture/);
  // The next try starts clean.
  page.browser.onRequest = () => true;
  page.click('passkeys');
  await settle();
  assert.equal(page.status.textContent, '');
  assert.equal(page.browser.stored.passkeys, true);
  assert.equal(page.shown('passkeys'), true);
});

test('turning the badge off stores the settings and takes the permission back', async () => {
  const page = await loadOptions({ granted: true });
  assert.equal(page.shown('badge'), true, 'a setting never stored, with the permission held, is on');
  assert.deepEqual(page.click('badge'), ['store', 'remove']);
  assert.deepEqual(page.stores(), [{ badge: false, passkeys: false }]);
  await settle();
  assert.deepEqual(page.browser.calls.filter(([name]) => name === 'remove'), [['remove', { origins: SITES }]]);
  assert.equal(page.shown('badge'), false);
  assert.equal(page.browser.granted, false);
  assert.deepEqual(page.stores(), [{ badge: false, passkeys: false }]);
});

test('a permission the browser won\'t take back leaves the feature off, as the user asked', async () => {
  const page = await loadOptions({ granted: true, stored: { passkeys: true, badge: false } });
  page.browser.onRemove = () => false;
  page.click('passkeys');
  await settle();
  assert.equal(page.browser.granted, true);
  assert.deepEqual(page.browser.stored, { passkeys: false, badge: false });
  assert.equal(page.shown('passkeys'), false);
  assert.equal(page.status.textContent, '');
});

test('a browser that refuses to take the permission back says so, and leaves the feature off', async () => {
  const page = await loadOptions({ granted: true, stored: { badge: true } });
  page.browser.onRemove = () => new Error('You cannot remove required permissions.');
  page.click('badge');
  await settle();
  assert.equal(page.browser.stored.badge, false);
  assert.equal(page.shown('badge'), false);
  assert.match(page.status.textContent, /refused: You cannot remove required permissions/);
});

test('a change made in the browser\'s own settings shows without reloading the page', async () => {
  const page = await loadOptions({ granted: true, stored: { badge: true, passkeys: true } });
  page.browser.granted = false;
  page.permissions.onRemoved.fire();
  await settle();
  assert.equal(page.shown('badge'), false);
  assert.equal(page.shown('passkeys'), false);

  page.browser.granted = true;
  page.permissions.onAdded.fire();
  await settle();
  assert.equal(page.shown('badge'), true);
  assert.equal(page.shown('passkeys'), true);
  assert.deepEqual(page.stores(), [], 'the page only shows');
});

test('a permission granted in the browser\'s own settings shows each feature on only while its setting is', async () => {
  const page = await loadOptions({ stored: { badge: false, passkeys: true } });
  page.browser.granted = true;
  page.permissions.onAdded.fire();
  await settle();
  assert.equal(page.shown('badge'), false);
  assert.equal(page.shown('passkeys'), true);
});

test('a browser that can\'t say shows both off', async () => {
  const page = await loadOptions({ stored: { badge: true, passkeys: true } });
  page.permissions.contains = async () => {
    throw new Error('not available');
  };
  page.browser.granted = true;
  page.permissions.onAdded.fire();
  await settle();
  assert.equal(page.shown('badge'), false);
  assert.equal(page.shown('passkeys'), false);
});

test('a storage that can\'t say shows both off', async () => {
  const page = await loadOptions({ granted: true, stored: { badge: true, passkeys: true } });
  assert.equal(page.shown('badge'), true);
  assert.equal(page.shown('passkeys'), true);
  page.storage.get = async () => {
    throw new Error('not available');
  };
  page.permissions.onAdded.fire();
  await settle();
  assert.equal(page.shown('badge'), false);
  assert.equal(page.shown('passkeys'), false);
});
