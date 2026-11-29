// Fakes for the browser, for the tests of background.js and popup.js. The
// scripts run unchanged in a fresh context that holds only what the test
// gives them: a `chrome` (and a `document`), as the browser would.

const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

function run(script, globals) {
  const source = fs.readFileSync(path.join(__dirname, '..', script), 'utf8');
  vm.runInNewContext(source, { URL, ...globals }, { filename: script });
}

// Values made inside the script's context have that context's prototypes;
// round-tripping them through JSON makes them comparable.
function plain(value) {
  return value === undefined ? undefined : JSON.parse(JSON.stringify(value));
}

// Lets the promises the script is waiting on run.
async function settle() {
  for (let i = 0; i < 10; i++) {
    await new Promise((resolve) => setImmediate(resolve));
  }
}

// A native messaging connection as the browser gives it to the extension,
// with the host's side in `answer` and `exit`.
class FakePort {
  constructor(chrome, name) {
    this.chrome = chrome;
    this.name = name;
    this.posted = [];
    this.disconnected = false;
    this.error = null;
    this.messageListeners = [];
    this.disconnectListeners = [];
    this.onMessage = { addListener: (fn) => this.messageListeners.push(fn) };
    this.onDisconnect = { addListener: (fn) => this.disconnectListeners.push(fn) };
  }

  postMessage(message) {
    this.posted.push(plain(message));
  }

  disconnect() {
    this.disconnected = true;
  }

  // The host answers.
  answer(message) {
    this.messageListeners.forEach((fn) => fn(message));
  }

  // The host goes away without answering, as Chromium reports it: in
  // `chrome.runtime.lastError` for the length of the callback.
  exitReportedInLastError(message) {
    this.disconnected = true;
    this.chrome.runtime.lastError = { message };
    this.disconnectListeners.forEach((fn) => fn(this));
    this.chrome.runtime.lastError = undefined;
  }

  // The same, as Firefox reports it: in the port's `error`.
  exitReportedInPortError(message) {
    this.disconnected = true;
    this.error = { message };
    this.disconnectListeners.forEach((fn) => fn(this));
  }
}

// `tabs` maps a tab id to the URL the browser holds for it.
function fakeBackgroundChrome(tabs) {
  const chrome = {
    ports: [],
    messageListeners: [],
    connectListeners: [],
    injections: [],
    // What injecting a file into a tab gives back, from the file's name; throwing
    // makes the injection fail.
    injectionResult: () => null,
    runtime: {
      lastError: undefined,
      getURL: (file) => `chrome-extension://abcdefgh/${file}`,
      onMessage: { addListener: (fn) => chrome.messageListeners.push(fn) },
      onConnect: { addListener: (fn) => chrome.connectListeners.push(fn) },
      connectNative: (name) => {
        const port = new FakePort(chrome, name);
        chrome.ports.push(port);
        return port;
      },
    },
    scripting: {
      executeScript: async ({ target, files }) => {
        chrome.injections.push({ tabId: target.tabId, files: plain(files) });
        return [{ frameId: 0, result: chrome.injectionResult(files[0]) }];
      },
    },
    tabs: {
      get: async (id) => {
        if (!(id in tabs)) {
          throw new Error(`No tab with id: ${id}.`);
        }
        return { id, url: tabs[id] };
      },
    },
  };
  return chrome;
}

const POPUP_SENDER = { id: 'abcdefgh', url: 'chrome-extension://abcdefgh/popup.html' };

// Loads background.js; `send` is a message from the popup (or from `sender`),
// resolving to what the background answers it.
function loadBackground(tabs) {
  const chrome = fakeBackgroundChrome(tabs);
  run('background.js', { chrome });
  const [listener] = chrome.messageListeners;
  // A popup opens: the port it connects with, which closes it when called.
  const openPopup = (sender = POPUP_SENDER) => {
    const port = {
      sender,
      disconnected: false,
      disconnectListeners: [],
      onDisconnect: { addListener: (fn) => port.disconnectListeners.push(fn) },
      disconnect: () => { port.disconnected = true; },
      close: () => port.disconnectListeners.forEach((fn) => fn(port)),
    };
    chrome.connectListeners.forEach((fn) => fn(port));
    return port;
  };
  const refused = (message, sender) => {
    let answered = false;
    const kept = listener(message, sender, () => { answered = true; });
    return { kept, answered };
  };
  const send = (message, sender = POPUP_SENDER) => new Promise((resolve) => {
    const answersLater = listener(message, sender, (answer) => resolve(plain(answer)));
    if (answersLater !== true) {
      throw new Error('the listener must keep the channel open for its answer');
    }
  });
  return { chrome, send, refused, openPopup };
}

// Just enough of the DOM for popup.js. `innerHTML` is not there to set: a
// script that tried would throw.
class FakeElement {
  constructor(tag) {
    this.tag = tag;
    this.className = '';
    this.children = [];
    this.ownText = '';
    this.listeners = {};
    this.style = {};
  }

  get textContent() {
    return this.ownText + this.children.map((child) => child.textContent).join('');
  }

  set textContent(text) {
    this.ownText = String(text);
    this.children = [];
  }

  set innerHTML(html) {
    throw new Error(`innerHTML set to ${html}`);
  }

  append(...nodes) {
    this.children.push(...nodes);
  }

  replaceChildren(...nodes) {
    this.ownText = '';
    this.children = nodes;
  }

  addEventListener(type, fn) {
    this.listeners[type] = fn;
  }

  click() {
    this.listeners.click();
  }
}

function fakeDocument() {
  const elements = {
    status: new FakeElement('p'),
    logins: new FakeElement('ul'),
    locked: new FakeElement('ul'),
    key: new FakeElement('ul'),
  };
  return {
    elements,
    getElementById: (id) => elements[id],
    createElement: (tag) => new FakeElement(tag),
  };
}

// Loads popup.js with the browser's active tab being `tabId`, and `ask`
// answering the messages it sends to the background.
async function loadPopup({ tabId = 7, ask }) {
  const document = fakeDocument();
  const sent = [];
  let connections = 0;
  const chrome = {
    tabs: { query: async () => [{ id: tabId }] },
    runtime: {
      connect: () => {
        connections += 1;
      },
      sendMessage: async (message) => {
        sent.push(plain(message));
        return ask(message);
      },
    },
  };
  run('popup.js', { chrome, document });
  await settle();
  const { status, logins, locked, key } = document.elements;
  return {
    sent,
    connections: () => connections,
    // Each colour key line as its kind's name and its colour.
    key: () => key.children.map((line) => [line.children[1].textContent, line.children[0].style.borderColor]),
    // Whether each login line can be picked.
    pickable: () => logins.children.map((line) => !line.className.split(' ').includes('unpickable')),
    status: () => status.textContent,
    // Each line as its parts' texts.
    logins: () => logins.children.map((line) => line.children.map((part) => part.textContent)),
    locked: () => locked.children.map((line) => line.textContent),
    unlockButton: (index) => locked.children[index].children[0],
  };
}

module.exports = { POPUP_SENDER, loadBackground, loadPopup, plain, settle };
