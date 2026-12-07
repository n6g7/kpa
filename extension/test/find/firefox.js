// Drives a headless Firefox with the test extension installed as a temporary
// add-on, over Marionette.

const fs = require('node:fs');
const net = require('node:net');
const path = require('node:path');
const { spawn } = require('node:child_process');

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
// The address Firefox gives the extension's pages, fixed by a preference.
const EXTENSION_UUID = '0c1f6b1e-52a5-4f06-9f0e-3a1d2c7e8b44';

function freePort() {
  return new Promise((resolve) => {
    const probe = net.createServer().listen(0, '127.0.0.1', () => {
      const { port } = probe.address();
      probe.close(() => resolve(port));
    });
  });
}

// Marionette's wire format: `<length>:<JSON>`, a command as
// `[0, id, name, params]` and its answer as `[1, id, error, result]`.
async function connectMarionette(port) {
  let socket;
  for (let i = 0; i < 1200 && !socket; i++) {
    socket = await new Promise((resolve) => {
      const candidate = net.connect(port, '127.0.0.1');
      candidate.once('connect', () => resolve(candidate));
      candidate.once('error', () => resolve(null));
    });
    if (!socket) {
      await sleep(100);
    }
  }
  if (!socket) {
    throw new Error('firefox did not start');
  }
  let buffered = Buffer.alloc(0);
  let nextId = 1;
  const pending = new Map();
  let greeted;
  const greeting = new Promise((resolve) => { greeted = resolve; });
  socket.on('data', (chunk) => {
    buffered = Buffer.concat([buffered, chunk]);
    for (;;) {
      const colon = buffered.indexOf(':');
      const length = colon < 0 ? NaN : Number(buffered.subarray(0, colon).toString());
      if (Number.isNaN(length) || buffered.length < colon + 1 + length) {
        return;
      }
      const message = JSON.parse(buffered.subarray(colon + 1, colon + 1 + length).toString());
      buffered = buffered.subarray(colon + 1 + length);
      if (Array.isArray(message)) {
        pending.get(message[1])(message);
      } else {
        greeted();
      }
    }
  });
  await greeting;
  return {
    async call(name, params = {}) {
      const id = nextId++;
      const body = JSON.stringify([0, id, name, params]);
      const answer = new Promise((resolve, reject) => {
        const timer = setTimeout(() => reject(new Error(`${name} got no answer`)), 120000);
        pending.set(id, (message) => {
          clearTimeout(timer);
          resolve(message);
        });
      });
      socket.write(`${Buffer.byteLength(body)}:${body}`);
      const [, , error, result] = await answer;
      if (error) {
        throw new Error(`${name}: ${error.message}`);
      }
      return result;
    },
    close: () => socket.destroy(),
  };
}

// `prefs` are lines of `user.js` to add to the profile's.
async function startFirefox({ binary, tree, profile, pageBase, prefs = [] }) {
  const manifest = JSON.parse(fs.readFileSync(path.join(tree, 'manifest.json'), 'utf8'));
  const extensionId = manifest.browser_specific_settings.gecko.id;
  const marionettePort = await freePort();
  fs.mkdirSync(profile, { recursive: true });
  fs.writeFileSync(path.join(profile, 'user.js'), [
    `user_pref("marionette.port", ${marionettePort});`,
    `user_pref("extensions.webextensions.uuids", ${JSON.stringify(JSON.stringify({ [extensionId]: EXTENSION_UUID }))});`,
    'user_pref("browser.shell.checkDefaultBrowser", false);',
    'user_pref("datareporting.policy.dataSubmissionEnabled", false);',
    ...prefs,
  ].join('\n'));
  const process = spawn(binary, [
    '--headless', '--no-remote', '--marionette', '--window-size=1280,900', '--profile', profile,
  ], { stdio: 'ignore', env: { ...globalThis.process.env, MOZ_HEADLESS: '1' } });

  const marionette = await connectMarionette(marionettePort);
  await marionette.call('WebDriver:NewSession', {});
  await marionette.call('Addon:Install', { path: tree, temporary: true });

  return {
    name: 'firefox',
    extensionUrl: `moz-extension://${EXTENSION_UUID}`,

    // Opens a tab on `url` and waits for it to load.
    async visit(url) {
      const { handle } = await marionette.call('WebDriver:NewWindow', { type: 'tab' });
      const select = () => marionette.call('WebDriver:SwitchToWindow', { handle });
      await select();
      await marionette.call('WebDriver:Navigate', { url });
      return {
        evaluate: async (expression) => {
          await select();
          const { value } = await marionette.call('WebDriver:ExecuteScript', {
            script: `return ${expression};`,
            args: [],
          });
          return value;
        },
        // Brings the tab to the front, so its window gets the focus back.
        focus: select,
        // Gives the tab a security key of its own, one that holds this
        // passkey (the values are Buffers, the private key as PKCS#8), so that
        // the browser's own `get` has something to answer with.
        addVirtualPasskey: async ({ rpId, credentialId, privateKey, userHandle }) => {
          await select();
          const { value: authenticatorId } = await marionette.call('WebAuthn:AddVirtualAuthenticator', {
            protocol: 'ctap2',
            transport: 'usb',
            hasResidentKey: true,
            hasUserVerification: true,
            isUserConsenting: true,
            isUserVerified: true,
          });
          await marionette.call('WebAuthn:AddCredential', {
            authenticatorId,
            credentialId: credentialId.toString('base64url'),
            isResidentCredential: true,
            rpId,
            privateKey: privateKey.toString('base64url'),
            userHandle: userHandle.toString('base64url'),
            signCount: 0,
          });
        },
        // Presses each key in turn, as the user's own keystrokes (WebDriver's
        // key codes), in the tab. A list of keys is held together, as Shift
        // and Tab are: pressed in order, released in reverse.
        press: async (...keys) => {
          await select();
          const down = (key) => ({ type: 'keyDown', value: key });
          const up = (key) => ({ type: 'keyUp', value: key });
          await marionette.call('WebDriver:PerformActions', {
            actions: [{
              type: 'key',
              id: 'keyboard',
              actions: keys.flatMap((key) => (Array.isArray(key)
                ? [...key.map(down), ...[...key].reverse().map(up)]
                : [down(key), up(key)])),
            }],
          });
        },
        close: async () => {
          await select();
          const remaining = await marionette.call('WebDriver:CloseWindow');
          await marionette.call('WebDriver:SwitchToWindow', { handle: remaining[0] });
        },
      };
    },

    // Opens a page of the extension in a tab. Marionette can't navigate to
    // one, so a test page's own tab goes there, which the test manifest's
    // `web_accessible_resources` allows. Marionette can't run a script in it
    // either, so the page reports to the test's server.
    async visitExtensionPage(url) {
      const tab = await this.visit(`${pageBase}/frame/blank`);
      await tab.evaluate(`void (location.href = ${JSON.stringify(url)})`);
      return tab;
    },

    async stop() {
      await marionette.call('Marionette:Quit', { flags: ['eForceQuit'] }).catch(() => {});
      marionette.close();
      await new Promise((resolve) => (process.exitCode === null ? process.once('exit', resolve) : resolve()));
    },
  };
}

module.exports = { startFirefox };
