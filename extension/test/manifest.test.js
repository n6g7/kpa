const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const { test } = require('node:test');

function manifest(name) {
  return JSON.parse(fs.readFileSync(path.join(__dirname, '..', name), 'utf8'));
}

test('the shared manifest grants no host at install, and the badge waits for the user\'s say', () => {
  const shared = manifest('manifest.json');
  assert.equal(shared.manifest_version, 3);
  // `storage` is for the session storage, in memory, where the background keeps
  // which entry was picked on a tab's previous page, and the local storage,
  // where the settings page keeps whether the badge is on.
  assert.deepEqual(shared.permissions, ['activeTab', 'nativeMessaging', 'scripting', 'storage']);
  // No host is granted at install and no content script is declared: the
  // badge's content script is registered by the background only once the user
  // has allowed these hosts in the settings page.
  assert.equal(shared.host_permissions, undefined);
  assert.deepEqual(shared.optional_host_permissions, ['http://*/*', 'https://*/*']);
  assert.equal(shared.optional_permissions, undefined);
  assert.equal(shared.content_scripts, undefined);
  assert.equal(shared.action.default_popup, 'popup.html');
  assert.deepEqual(shared.options_ui, { page: 'options.html', open_in_tab: true });
  assert.equal(shared.web_accessible_resources, undefined);
  assert.equal(shared.externally_connectable, undefined);
  assert.deepEqual(shared.commands._execute_action.suggested_key, {
    default: 'Alt+Shift+K',
    mac: 'Command+Shift+K',
  });
});

test('the settings page is the one the manifest names, and loads its script', () => {
  const shared = manifest('manifest.json');
  const html = fs.readFileSync(path.join(__dirname, '..', shared.options_ui.page), 'utf8');
  assert.match(html, /<script src="options\.js"><\/script>/);
  assert.doesNotMatch(html, /<script(?![^>]* src=)/, 'no inline script');
  assert.ok(fs.existsSync(path.join(__dirname, '..', 'options.js')));
});

test('the hosts the background and the settings page ask for are the manifest\'s optional ones', () => {
  const { optional_host_permissions: hosts } = manifest('manifest.json');
  const sites = (file) => {
    const source = fs.readFileSync(path.join(__dirname, '..', file), 'utf8');
    return JSON.parse(/const SITES = \{ origins: (\[.*?\]) \};/.exec(source)[1].replace(/'/g, '"'));
  };
  assert.deepEqual(sites('background.js'), hosts);
  assert.deepEqual(sites('options.js'), hosts);
});

test('every icon the manifest names is a PNG of its size', () => {
  const shared = manifest('manifest.json');
  for (const icons of [shared.icons, shared.action.default_icon]) {
    for (const [size, file] of Object.entries(icons)) {
      const png = fs.readFileSync(path.join(__dirname, '..', file));
      assert.equal(png.toString('latin1', 1, 4), 'PNG', file);
      // IHDR's width and height, right after the signature and the chunk's header.
      assert.equal(png.readUInt32BE(16), Number(size), file);
      assert.equal(png.readUInt32BE(20), Number(size), file);
    }
  }
});

test('the version comes from packaging', () => {
  for (const name of ['manifest.json', 'manifest.chromium.json', 'manifest.firefox.json']) {
    assert.equal(manifest(name).version, undefined, name);
  }
});

test('the keys one browser reads stay out of the shared manifest and the other\'s', () => {
  const shared = manifest('manifest.json');
  const chromium = manifest('manifest.chromium.json');
  const firefox = manifest('manifest.firefox.json');
  for (const key of [...Object.keys(chromium), ...Object.keys(firefox)]) {
    assert.equal(shared[key], undefined, key);
  }
  assert.deepEqual(Object.keys(chromium).sort(), ['background', 'key', 'minimum_chrome_version']);
  assert.deepEqual(Object.keys(firefox).sort(), ['background', 'browser_specific_settings']);
  assert.deepEqual(chromium.background, { service_worker: 'background.js' });
  assert.deepEqual(firefox.background, { scripts: ['background.js', 'passkey-background.js'] });
});

test('Chromium: an RSA 2048 public key, and the version that has promises everywhere', () => {
  const chromium = manifest('manifest.chromium.json');
  const key = crypto.createPublicKey({
    key: Buffer.from(chromium.key, 'base64'),
    format: 'der',
    type: 'spki',
  });
  assert.equal(key.asymmetricKeyType, 'rsa');
  assert.equal(key.asymmetricKeyDetails.modulusLength, 2048);
  assert.equal(chromium.minimum_chrome_version, '121');
});

test('Firefox: a braced GUID, version 140, no data collected', () => {
  const { gecko } = manifest('manifest.firefox.json').browser_specific_settings;
  assert.match(gecko.id, /^\{[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\}$/);
  assert.equal(gecko.strict_min_version, '140.0');
  assert.deepEqual(gecko.data_collection_permissions, { required: ['none'] });
});

// Firefox for Android has no native messaging, so kpa doesn't run there. The
// key only keeps addons.mozilla.org's validator from reading the desktop
// minimum as Android's: 140 predates `data_collection_permissions`, which
// Firefox for Android takes from 142.
test('Firefox for Android: version 142, where data_collection_permissions begins', () => {
  const settings = manifest('manifest.firefox.json').browser_specific_settings;
  assert.deepEqual(settings.gecko_android, { strict_min_version: '142.0' });
});
