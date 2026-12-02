const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const { test } = require('node:test');

function manifest(name) {
  return JSON.parse(fs.readFileSync(path.join(__dirname, '..', name), 'utf8'));
}

test('the shared manifest asks for no more than the popup uses', () => {
  const shared = manifest('manifest.json');
  assert.equal(shared.manifest_version, 3);
  assert.deepEqual(shared.permissions, ['activeTab', 'nativeMessaging', 'scripting']);
  assert.equal(shared.host_permissions, undefined);
  assert.equal(shared.optional_permissions, undefined);
  assert.equal(shared.content_scripts, undefined);
  assert.equal(shared.action.default_popup, 'popup.html');
  assert.equal(shared.commands._execute_action.suggested_key.default, 'Alt+Shift+K');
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
  assert.deepEqual(firefox.background, { scripts: ['background.js'] });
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
