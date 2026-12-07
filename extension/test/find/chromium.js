// Drives a headless Chromium with the test extension loaded, over the
// DevTools protocol.

const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const { spawn } = require('node:child_process');

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

// The id Chromium gives an extension: the first 32 hex digits of its key's
// SHA-256, `0` to `f` written as `a` to `p`.
function extensionId(manifest) {
  const hash = crypto.createHash('sha256').update(Buffer.from(manifest.key, 'base64')).digest('hex');
  return hash.slice(0, 32).replace(/./g, (digit) => String.fromCharCode(97 + parseInt(digit, 16)));
}

async function connect(url) {
  const socket = new WebSocket(url);
  await new Promise((resolve, reject) => {
    socket.onopen = resolve;
    socket.onerror = () => reject(new Error(`cannot connect to ${url}`));
  });
  let nextId = 1;
  const pending = new Map();
  socket.onmessage = (event) => {
    const message = JSON.parse(event.data);
    if (pending.has(message.id)) {
      pending.get(message.id)(message);
    }
  };
  return {
    send: (method, params = {}) => new Promise((resolve, reject) => {
      const id = nextId++;
      const timer = setTimeout(() => reject(new Error(`${method} got no answer`)), 60000);
      pending.set(id, (message) => {
        clearTimeout(timer);
        resolve(message);
      });
      socket.send(JSON.stringify({ id, method, params }));
    }),
    close: () => socket.close(),
  };
}

async function waitForPort(profile, process) {
  const file = path.join(profile, 'DevToolsActivePort');
  for (let i = 0; i < 1200; i++) {
    if (process.exitCode !== null) {
      throw new Error(`chromium exited with ${process.exitCode}`);
    }
    if (fs.existsSync(file)) {
      return Number(fs.readFileSync(file, 'utf8').split('\n')[0]);
    }
    await sleep(100);
  }
  throw new Error('chromium did not start');
}

async function startChromium({ binary, tree, profile }) {
  const manifest = JSON.parse(fs.readFileSync(path.join(tree, 'manifest.json'), 'utf8'));
  const process = spawn(binary, [
    '--headless=new',
    '--no-sandbox',
    '--disable-gpu',
    '--disable-dev-shm-usage',
    '--no-first-run',
    '--window-size=1280,900',
    '--remote-debugging-port=0',
    `--user-data-dir=${profile}`,
    `--load-extension=${tree}`,
    'about:blank',
  ], { stdio: 'ignore' });
  const port = await waitForPort(profile, process);
  const api = (route, method = 'GET') => fetch(`http://127.0.0.1:${port}${route}`, { method }).then((r) => r.json());

  return {
    name: 'chromium',
    extensionUrl: `chrome-extension://${extensionId(manifest)}`,

    // Opens a tab on `url` and waits for it to load.
    async visit(url) {
      // The DevTools server takes the rest of its URL as the page's, after
      // decoding it once, so what would end or split it is escaped.
      const target = await api(`/json/new?${url.replace(/%/g, '%25').replace(/#/g, '%23').replace(/&/g, '%26')}`, 'PUT');
      const tab = await connect(target.webSocketDebuggerUrl);
      const evaluate = async (expression) => {
        const { result } = await tab.send('Runtime.evaluate', { expression, returnByValue: true });
        return result.result.value;
      };
      const loaded = `location.href === ${JSON.stringify(url)} && document.readyState === 'complete'`;
      for (let i = 0; i < 100 && !(await evaluate(loaded)); i++) {
        await sleep(100);
      }
      return {
        evaluate,
        // Brings the tab to the front, so its window gets the focus back.
        focus: () => tab.send('Page.bringToFront'),
        // Gives the tab a security key of its own, one that holds this
        // passkey (the values are Buffers, the private key as PKCS#8), so that
        // the browser's own `get` has something to answer with.
        addVirtualPasskey: async ({ rpId, credentialId, privateKey, userHandle }) => {
          await tab.send('WebAuthn.enable');
          const { result } = await tab.send('WebAuthn.addVirtualAuthenticator', {
            options: {
              protocol: 'ctap2',
              ctap2Version: 'ctap2_1',
              transport: 'usb',
              hasResidentKey: true,
              hasUserVerification: true,
              isUserVerified: true,
              automaticPresenceSimulation: true,
            },
          });
          const added = await tab.send('WebAuthn.addCredential', {
            authenticatorId: result.authenticatorId,
            credential: {
              credentialId: credentialId.toString('base64'),
              isResidentCredential: true,
              rpId,
              privateKey: privateKey.toString('base64'),
              userHandle: userHandle.toString('base64'),
              signCount: 0,
            },
          });
          if (added.error) {
            throw new Error(`WebAuthn.addCredential: ${added.error.message}`);
          }
        },
        close: async () => {
          tab.close();
          await fetch(`http://127.0.0.1:${port}/json/close/${target.id}`);
        },
      };
    },

    // Opens a page of the extension in a tab.
    visitExtensionPage(url) {
      return this.visit(url);
    },

    async stop() {
      process.kill();
      await new Promise((resolve) => (process.exitCode === null ? process.once('exit', resolve) : resolve()));
    },
  };
}

module.exports = { startChromium };
