// Fakes for the browser, for the tests of background.js and popup.js. The
// scripts run unchanged in a fresh context that holds only what the test
// gives them: a `chrome` (and a `document`), as the browser would.

const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

function run(script, globals) {
  const context = vm.createContext({ URL, AbortController, ...globals });
  const load = (file) => vm.runInContext(
    fs.readFileSync(path.join(__dirname, '..', file), 'utf8'),
    context,
    { filename: file },
  );
  // Chromium's service worker loads more scripts into its scope with
  // `importScripts`; Firefox's page lists them in its manifest. A script that
  // asks for none of them is given none.
  if (script === 'background.js') {
    context.importScripts = load;
  }
  load(script);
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

// A connection a relay opens to the background, as the background is given it:
// `send` is the relay's message, `close` the relay going, and `answers` what the
// background sent.
class FakeRelayPort {
  constructor(name, sender) {
    this.name = name;
    this.sender = sender;
    this.answers = [];
    this.disconnected = false;
    this.messageListeners = [];
    this.disconnectListeners = [];
    this.onMessage = { addListener: (fn) => this.messageListeners.push(fn) };
    this.onDisconnect = { addListener: (fn) => this.disconnectListeners.push(fn) };
  }

  postMessage(message) {
    this.answers.push(plain(message));
  }

  // The background closes it.
  disconnect() {
    this.disconnected = true;
  }

  send(message) {
    this.messageListeners.forEach((fn) => fn(message));
  }

  // The relay closes it, or the page it serves goes.
  close() {
    this.disconnected = true;
    this.disconnectListeners.forEach((fn) => fn(this));
  }
}

const EXTENSION_ID = 'abcdefgh';

// An event the browser fires, with the listeners the script gave it.
function fakeEvent() {
  const listeners = [];
  return {
    listeners,
    addListener: (fn) => listeners.push(fn),
    fire: (...args) => listeners.forEach((fn) => fn(...args)),
  };
}

// What the browser's `storage.onChanged` is given for `set(items)`.
function changesOf(items) {
  return Object.fromEntries(Object.keys(items).map((key) => [key, { newValue: plain(items[key]) }]));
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
    // Whether the user has granted the optional host permissions.
    granted: false,
    // The content scripts registered, as the script registered them.
    registered: [],
    // The badge of each tab: `{text, color, textColor}`.
    badges: {},
    // What the content script of a tab answers to a message it is sent; a tab
    // with no entry has no content script, as the browser reports it.
    contentScripts: {},
    // The messages sent to the tabs' content scripts, as `[tabId, message]`.
    toTabs: [],
    // The session storage's items, by key, and the time in milliseconds the
    // script's clock tells.
    stored: {},
    // The local storage's items, by key: the settings.
    settings: {},
    now: 1_700_000_000_000,
    runtime: {
      id: EXTENSION_ID,
      lastError: undefined,
      getURL: (file) => `chrome-extension://${EXTENSION_ID}/${file}`,
      onMessage: { addListener: (fn) => chrome.messageListeners.push(fn) },
      onConnect: fakeEvent(),
      onStartup: fakeEvent(),
      onInstalled: fakeEvent(),
      connectNative: (name) => {
        const port = new FakePort(chrome, name);
        chrome.ports.push(port);
        return port;
      },
    },
    storage: {
      // Fired for a change of either area, as the browser does: for the one
      // that made it too, and with the area's name.
      onChanged: fakeEvent(),
      session: {
        // Like the browser's: a key, or `null` for every item.
        get: async (key) => (key === null
          ? plain(chrome.stored)
          : (key in chrome.stored ? { [key]: plain(chrome.stored[key]) } : {})),
        set: async (items) => {
          Object.assign(chrome.stored, plain(items));
          chrome.storage.onChanged.fire(changesOf(items), 'session');
        },
        // A key or a list of them.
        remove: async (keys) => { [].concat(keys).forEach((key) => { delete chrome.stored[key]; }); },
      },
      local: {
        get: async (key) => (key in chrome.settings ? { [key]: plain(chrome.settings[key]) } : {}),
        set: async (items) => {
          Object.assign(chrome.settings, plain(items));
          chrome.storage.onChanged.fire(changesOf(items), 'local');
        },
      },
    },
    permissions: {
      onAdded: fakeEvent(),
      onRemoved: fakeEvent(),
      contains: async (permissions) => {
        chrome.permissionsAsked = plain(permissions);
        return chrome.granted;
      },
    },
    scripting: {
      executeScript: async ({ target, files, func, args }) => {
        const what = files ? files.at(-1) : 'function';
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
      getRegisteredContentScripts: async ({ ids }) => chrome.registered.filter((script) => ids.includes(script.id)),
      registerContentScripts: async (scripts) => {
        for (const script of scripts) {
          if (chrome.registered.some((each) => each.id === script.id)) {
            throw new Error(`Duplicate script ID '${script.id}'`);
          }
        }
        chrome.registered.push(...plain(scripts));
      },
      unregisterContentScripts: async ({ ids }) => {
        for (const id of ids) {
          if (!chrome.registered.some((script) => script.id === id)) {
            throw new Error(`Nonexistent script ID '${id}'`);
          }
        }
        chrome.registered = chrome.registered.filter((script) => !ids.includes(script.id));
      },
    },
    action: {
      setBadgeText: async ({ tabId, text }) => {
        chrome.badges[tabId] = { ...chrome.badges[tabId], text };
      },
      setBadgeBackgroundColor: async ({ tabId, color }) => {
        chrome.badges[tabId] = { ...chrome.badges[tabId], color };
      },
      setBadgeTextColor: async ({ tabId, color }) => {
        chrome.badges[tabId] = { ...chrome.badges[tabId], textColor: color };
      },
    },
    // `tabs` has no events: a background that listened to tab updates or
    // activations would wake for every navigation and tab switch of a user who
    // never turned the badge on, so loading one that does fails here.
    tabs: {
      get: async (id) => {
        if (!(id in tabs)) {
          throw new Error(`No tab with id: ${id}.`);
        }
        return { id, url: tabs[id] };
      },
      // Without `url`, every tab, with no URL: that is all a script with no
      // host permission gets.
      query: async ({ url } = {}) => Object.entries(tabs)
        .filter(([, tabUrl]) => !url || /^https?:\/\//.test(tabUrl || ''))
        .map(([id, tabUrl]) => ({ id: Number(id), ...(url && { url: tabUrl }) })),
      sendMessage: async (tabId, message, options) => {
        chrome.toTabs.push([tabId, plain(message), plain(options)]);
        if (!(tabId in chrome.contentScripts)) {
          throw new Error('Could not establish connection. Receiving end does not exist.');
        }
        return plain(chrome.contentScripts[tabId](message));
      },
    },
  };
  return chrome;
}

const POPUP_SENDER = { id: EXTENSION_ID, url: `chrome-extension://${EXTENSION_ID}/popup.html` };

// What the browser says of a content script's message: its extension, its tab
// and top frame, and the page's URL.
function contentScriptSender(tabId, url) {
  return { id: EXTENSION_ID, tab: { id: tabId, url }, frameId: 0, url };
}

// The same for a frame of the tab: `frameUrl` is the frame's own.
function frameSender(tabId, tabUrl, frameId, frameUrl) {
  return { id: EXTENSION_ID, tab: { id: tabId, url: tabUrl }, frameId, url: frameUrl };
}

// Loads background.js; `send` is a message from the popup (or from `sender`),
// resolving to what the background answers it. Its timers, like its clock, only
// move when the test says: `advance` lets time go by.
function loadBackground(tabs) {
  const chrome = fakeBackgroundChrome(tabs);
  // What the script logs as warnings, as text.
  const warnings = [];
  const console = { warn: (...parts) => warnings.push(parts.map(String).join(' ')) };
  const timers = [];
  const setTimeout = (fn, ms) => {
    timers.push({ fn, at: chrome.now + ms });
  };
  run('background.js', { chrome, console, setTimeout, Date: { now: () => chrome.now } });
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
  // The content script of tab `tabId` tells the background its answer may have
  // changed.
  const refresh = (tabId, sender = contentScriptSender(tabId, tabs[tabId])) => {
    listener({ type: 'refresh-badge' }, sender, () => {});
  };
  // The settings page stores the badge's setting, or passkeys', and the browser
  // tells the extension.
  const setBadge = async (on) => {
    await chrome.storage.local.set({ badge: on });
    await settle();
  };
  const setPasskeys = async (on) => {
    await chrome.storage.local.set({ passkeys: on });
    await settle();
  };
  // A relay's connection from a frame of a tab, which the background is given
  // to serve; null if it closed the connection at once.
  const connect = (sender, name = 'passkey') => {
    const port = new FakeRelayPort(name, sender);
    chrome.runtime.onConnect.fire(port);
    return port;
  };
  // The user grants, or takes back, the optional host permissions, and the
  // browser tells the extension.
  const grant = async () => {
    chrome.granted = true;
    chrome.permissions.onAdded.fire({ origins: ['http://*/*', 'https://*/*'] });
    await settle();
  };
  const revoke = async () => {
    chrome.granted = false;
    chrome.permissions.onRemoved.fire({ origins: ['http://*/*', 'https://*/*'] });
    await settle();
  };
  // Time goes by, `ms` milliseconds; what falls due runs, in its order, and
  // what it starts is let run before the next.
  const advance = async (ms) => {
    const until = chrome.now + ms;
    for (;;) {
      const due = timers.filter((timer) => timer.at <= until).sort((a, b) => a.at - b.at)[0];
      if (!due) {
        break;
      }
      timers.splice(timers.indexOf(due), 1);
      chrome.now = Math.max(chrome.now, due.at);
      due.fn();
      await settle();
    }
    chrome.now = until;
    await settle();
  };
  return {
    chrome, warnings, send, refused, refresh, setBadge, setPasskeys, connect, grant, revoke, advance,
  };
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
    this.attributes = {};
    this.dataset = {};
    this.title = '';
    this.value = '';
    this.hidden = false;
    // `style.setProperty` stores into the style under the property's name.
    this.style = { setProperty: (name, value) => { this.style[name] = value; } };
  }

  setAttribute(name, value) {
    this.attributes[name] = String(value);
  }

  hasClass(name) {
    return this.className.split(' ').includes(name);
  }

  // The child with this class.
  child(name) {
    return this.children.find((node) => node.hasClass(name));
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
  const body = new FakeElement('body');
  let active = body;
  // The tag of each element made with `createElement`.
  const created = [];
  const elements = {
    status: new FakeElement('p'),
    logins: new FakeElement('ul'),
    locked: new FakeElement('ul'),
    key: new FakeElement('ul'),
    origin: new FakeElement('span'),
    escfield: new FakeElement('span'),
    searchbar: new FakeElement('div'),
    search: new FakeElement('input'),
    settings: new FakeElement('button'),
  };
  elements.search.focus = () => { active = elements.search; };
  elements.search.blur = () => { active = body; };
  return {
    elements,
    get activeElement() {
      return active;
    },
    getElementById: (id) => elements[id],
    createElement: (tag) => {
      created.push(tag);
      return new FakeElement(tag);
    },
    createElementNS: (namespace, tag) => new FakeElement(tag),
    created,
    addEventListener: (type, fn) => { listeners[type] = fn; },
    // A key pressed, with `target` focused (the focused element by default);
    // whether the browser's own action for it was prevented, and whether the
    // event was kept from going further.
    press: (key, target = active, modifiers = {}) => {
      let prevented = false;
      let stopped = false;
      listeners.keydown({
        key,
        target,
        ...modifiers,
        preventDefault: () => { prevented = true; },
        stopPropagation: () => { stopped = true; },
      });
      return { prevented, stopped };
    },
  };
}

// Loads popup.js with the browser's active tab being `tabId`, and `ask`
// answering the messages it sends to the background.
async function loadPopup({ tabId = 7, ask, firefox = false }) {
  const document = fakeDocument();
  const sent = [];
  let closed = false;
  let optionsOpened = 0;
  const chrome = {
    tabs: { query: async () => [{ id: tabId }] },
    runtime: {
      // Only Firefox has this.
      ...(firefox && { getBrowserInfo: async () => ({ name: 'Firefox' }) }),
      openOptionsPage: async () => { optionsOpened += 1; },
      sendMessage: async (message) => {
        sent.push(plain(message));
        return ask(message);
      },
    },
  };
  run('popup.js', { chrome, document, window: { close: () => { closed = true; } } });
  await settle();
  const { status, logins, locked, key, origin, searchbar, search, escfield, settings } = document.elements;
  const lines = () => [...logins.children, ...locked.children];
  const fillsOf = (line) => line.child('fills');
  return {
    sent,
    press: (keyName, modifiers) => document.press(keyName, undefined, modifiers),
    closed: () => closed,
    // The settings button: a click on it, a key pressed with it focused, and
    // how many times the options page was opened.
    clickSettings: () => settings.click(),
    pressOnSettings: (keyName) => document.press(keyName, settings),
    optionsOpened: () => optionsOpened,
    // What the hint for Esc says it does in the search field.
    escapeHint: () => escfield.textContent,
    status: () => status.textContent,
    // The tone the status line has, which a style tells apart.
    statusTone: () => status.className,
    // The page's host, and whether it is marked as plain http.
    origin: () => origin.textContent,
    originScheme: () => origin.dataset.scheme,
    // Each colour key line as its kind's name and its colour.
    key: () => key.children.map((line) => [line.children[1].textContent, line.style['--c']]),
    // The search field: whether it is there, what it holds and whether it has
    // the focus; and typing a query into it, as the browser raises it.
    searchShown: () => !searchbar.hidden,
    searchValue: () => search.value,
    searchFocused: () => document.activeElement === search,
    type: (text) => {
      search.value = text;
      search.listeners.input();
    },
    // A search result's line: where it belongs as the line shows it, whether it
    // says it isn't for this page, and how it says so in words.
    url: (index) => {
      const url = logins.children[index].child('who').child('url');
      return url && {
        text: url.textContent,
        other: url.hasClass('other'),
        title: url.title,
        name: url.attributes['aria-label'],
      };
    },
    // Each login line's icon: the `src` and `alt` of its image, or 'key' for the
    // glyph; and how many `<img>` elements the popup has made.
    icons: () => logins.children.map((line) => {
      const icon = line.child('icon');
      return icon.tag === 'img' ? { src: icon.src, alt: icon.alt } : 'key';
    }),
    imagesMade: () => document.created.filter((tag) => tag === 'img').length,
    // Every line, logins then Unlock lines, by its number.
    numbers: () => lines().map((line) => line.child('number').textContent),
    // Each login line's title, username and database, as many as it has, and
    // what its pick fills in words.
    logins: () => logins.children.map((line) => [
      ...line.child('who').children.map((part) => part.textContent),
      ...(line.child('db') ? [line.child('db').textContent] : []),
      fillsOf(line).title,
    ]),
    // A login line's squares, as the colour each is filled with or null if it
    // is empty, in their slots.
    squares: (index) => fillsOf(logins.children[index]).children
      .map((square) => (square.hasClass('filled') ? square.style['--c'] : null)),
    // What a login line's squares say to a screen reader.
    squareName: (index) => fillsOf(logins.children[index]).attributes['aria-label'],
    // The Unlock lines' texts.
    locked: () => locked.children.map((line) => line.child('label').textContent),
    // Whether each line, logins then Unlock lines, is selected, can be picked,
    // and the line itself to click.
    selected: () => lines().map((line) => line.hasClass('selected')),
    pickable: () => lines().map((line) => !line.hasClass('unpickable')),
    line: (index) => lines()[index],
  };
}

module.exports = {
  EXTENSION_ID, POPUP_SENDER, contentScriptSender, frameSender, loadBackground, loadPopup, plain, run, settle,
};
