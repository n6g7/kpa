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
    injections: [],
    // What injecting a file (by its name) or a function into a tab gives back,
    // from what is injected and the arguments; throwing makes the injection
    // fail.
    injectionResult: () => null,
    runtime: {
      lastError: undefined,
      getURL: (file) => `chrome-extension://abcdefgh/${file}`,
      onMessage: { addListener: (fn) => chrome.messageListeners.push(fn) },
      connectNative: (name) => {
        const port = new FakePort(chrome, name);
        chrome.ports.push(port);
        return port;
      },
    },
    scripting: {
      executeScript: async ({ target, files, func, args }) => {
        const what = files ? files[0] : 'function';
        chrome.injections.push({
          tabId: target.tabId,
          ...(target.documentIds && { documentIds: plain(target.documentIds) }),
          ...(files && { files: plain(files) }),
          ...(args && { args: plain(args) }),
        });
        return [{
          frameId: 0,
          result: chrome.injectionResult(what, plain(args)),
          // The document the injection went to, when the browser names one.
          ...(chrome.documentId && { documentId: chrome.documentId }),
        }];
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
  return { chrome, send, refused };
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

  get tagName() {
    return this.tag.toUpperCase();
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
  const listeners = {};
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
    addEventListener: (type, fn) => { listeners[type] = fn; },
    // A key pressed with `target` focused; whether the browser's own action
    // for it was prevented.
    press: (key, target = new FakeElement('body')) => {
      let prevented = false;
      listeners.keydown({ key, target, preventDefault: () => { prevented = true; } });
      return { prevented };
    },
  };
}

// Loads popup.js with the browser's active tab being `tabId`, and `ask`
// answering the messages it sends to the background.
async function loadPopup({ tabId = 7, ask }) {
  const document = fakeDocument();
  const sent = [];
  let closed = false;
  const chrome = {
    tabs: { query: async () => [{ id: tabId }] },
    runtime: {
      sendMessage: async (message) => {
        sent.push(plain(message));
        return ask(message);
      },
    },
  };
  run('popup.js', { chrome, document, window: { close: () => { closed = true; } } });
  await settle();
  const { status, logins, locked, key } = document.elements;
  return {
    sent,
    // Each colour key line as its kind's name and its colour.
    key: () => key.children.map((line) => [line.children[1].textContent, line.children[0].style.borderColor]),
    // Whether each login line can be picked.
    pickable: () => logins.children.map((line) => !line.className.split(' ').includes('unpickable')),
    status: () => status.textContent,
    press: (key, target) => document.press(key, target),
    closed: () => closed,
    // Each login line's number, and its other parts' texts.
    numbers: () => logins.children.map((line) => line.children[0].textContent),
    logins: () => logins.children.map((line) => line.children.slice(1).map((part) => part.textContent)),
    // Which logins are selected, and the line to click.
    selected: () => logins.children.map((line) => line.className.split(' ').includes('selected')),
    line: (index) => logins.children[index],
    locked: () => locked.children.map((line) => line.textContent),
    unlockButton: (index) => locked.children[index].children[0],
  };
}

module.exports = { POPUP_SENDER, loadBackground, loadPopup, plain, settle };
