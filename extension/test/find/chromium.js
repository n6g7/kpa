// Drives a headless Chromium with the test extension loaded, over the
// DevTools protocol.

const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const { spawn } = require('node:child_process');
const { waitUntil } = require('./wait');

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

// The port Chromium's DevTools server answers on. The file names the port
// before the server accepts, and may be read half written, so each try reads
// it again and asks the server for its version.
function waitForPort(profile, process, stderr) {
  const file = path.join(profile, 'DevToolsActivePort');
  return waitUntil(async () => {
    const port = Number(fs.readFileSync(file, 'utf8').split('\n')[0]);
    if (!port) {
      return undefined;
    }
    await fetch(`http://127.0.0.1:${port}/json/version`);
    return port;
  }, {
    what: 'chromium',
    gone: () => (process.exitCode === null ? null : `exited with ${process.exitCode}`),
  }).catch((error) => {
    throw new Error(`${error.message}\nchromium's stderr:\n${stderr()}`);
  });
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
  ], { stdio: ['ignore', 'ignore', 'pipe'] });
  let stderr = '';
  process.stderr.on('data', (chunk) => { stderr = (stderr + chunk).slice(-4000); });
  const port = await waitForPort(profile, process, () => stderr);
  const api = (route, method = 'GET') => fetch(`http://127.0.0.1:${port}${route}`, { method }).then((r) => r.json());

  return {
    name: 'chromium',
    extensionUrl: `chrome-extension://${extensionId(manifest)}`,

    // Opens a tab on `url` and waits for it to load: in front, or with
    // `background`, behind the tabs there are, where it stays hidden until its
    // `focus`.
    async visit(url, { background = false } = {}) {
      let target;
      if (background) {
        const browser = await connect((await api('/json/version')).webSocketDebuggerUrl);
        const { result } = await browser.send('Target.createTarget', { url, background: true });
        browser.close();
        target = (await api('/json/list')).find((each) => each.id === result.targetId);
      } else {
        // The DevTools server takes the rest of its URL as the page's, after
        // decoding it once, so what would end or split it is escaped.
        target = await api(`/json/new?${url.replace(/%/g, '%25').replace(/#/g, '%23').replace(/&/g, '%26')}`, 'PUT');
      }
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
