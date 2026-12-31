// The end-to-end test of the browser extension, run in a machine with a real
// `kpa serve`, the native messaging host and the host manifests the package
// carries, in headless Chromium and Firefox. nix/browser-e2e-check.nix sets the
// machine up and says what stands in for what.
//
// The environment:
//   KPA_TEST_CHROMIUM, KPA_TEST_FIREFOX: the browsers' executables;
//   KPA_TREE_CHROMIUM, KPA_TREE_FIREFOX: each browser's extension tree, as it
//     ships;
//   KPA_BIN: the `kpa` client, to list the databases' entries and lock one
//     again;
//   KPA_E2E_ASKED: where the password prompt's program writes what it was asked;
//   KPA_E2E_PASSKEY_PROMPT: the start of the names of the files of the confirm
//     prompt's program: what it was asked (`-asked`, `-asked.data`), what it is
//     to answer (`-mode`: `allow`, `deny` or `hold`, which waits to be killed)
//     and, when it holds, its process id (`-pid`);
//   KPA_E2E_PASSKEYS: the passkeys the databases hold, as each site checks them
//     (nix/browser-e2e/databases.py).
//
// What a tab's page shows comes from the test's own server; what the popup
// would send comes from the driver page of the test tree (driver.js); and
// the answers are those of the shipped background, which asks kpa through the
// native messaging host.

const assert = require('node:assert/strict');
const { execFileSync } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { startChromium } = require('../find/chromium');
const { startFirefox } = require('../find/firefox');
const { startServer } = require('./server');
const { currentCodes } = require('./totp');

// The seed of the entry `Shop`, and its digits, in the test's databases
// (nix/browser-e2e/databases.py).
const SEED = 'JBSWY3DPEHPK3PXP';
const DIGITS = 6;

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

function required(name) {
  if (!process.env[name]) {
    throw new Error(`${name} is not set`);
  }
  return process.env[name];
}

// The files under `dir`, by path from it, in order.
function listFiles(dir, prefix = '') {
  return fs.readdirSync(dir, { withFileTypes: true }).flatMap((entry) => (
    entry.isDirectory()
      ? listFiles(path.join(dir, entry.name), `${prefix}${entry.name}/`)
      : [`${prefix}${entry.name}`]
  )).sort();
}

// What the extension ships: its scripts, popup, settings page, manifest and
// icons.
const SHIPPED_FILES = [
  'background.js',
  'fill.js',
  'find.js',
  'finder.js',
  'icons/kpa-128.png',
  'icons/kpa-16.png',
  'icons/kpa-32.png',
  'icons/kpa-48.png',
  'manifest.json',
  'options.html',
  'options.js',
  'passkey-background.js',
  'passkey-page.js',
  'passkey-relay.js',
  'popup.html',
  'popup.js',
  'watch.js',
];

// The hosts the extension asks for only if the user allows them in its
// settings page, which the badge needs.
const OPTIONAL_HOSTS = ['http://*/*', 'https://*/*'];

// What the test adds to a shipped tree stays out of it: no host permission
// granted at install and no content script declared (the extension registers
// its own once the user has allowed the optional hosts), no page of the
// extension that a web page may open, no script that isn't the extension's own.
function assertShipped(tree) {
  const manifest = JSON.parse(fs.readFileSync(path.join(tree, 'manifest.json'), 'utf8'));
  assert.equal(manifest.host_permissions, undefined, `${tree} asks for host permissions`);
  assert.deepEqual(manifest.optional_host_permissions, OPTIONAL_HOSTS, `${tree} asks for other optional host permissions`);
  assert.equal(manifest.content_scripts, undefined, `${tree} declares a content script`);
  assert.deepEqual(manifest.options_ui, { page: 'options.html', open_in_tab: true }, `${tree} has no settings page`);
  assert.equal(manifest.web_accessible_resources, undefined, `${tree} has web-accessible resources`);
  assert.equal(manifest.externally_connectable, undefined, `${tree} is externally connectable`);
  assert.deepEqual(listFiles(tree), SHIPPED_FILES, `${tree} carries something that isn't the extension's`);
}

// The shipped tree with the test's additions, in a directory of its own: the
// optional hosts, granted, which stands in for the toolbar click that grants a
// tab's access and for the user allowing the extension to look at every page
// in its settings (a browser's prompt for that can't be answered here, so the
// grant itself is tested with fakes, in extension/test/badge.test.js); the
// hook that answers the driver page; and the driver page, which is
// web-accessible for the browser that can only reach it from a web page.
function testTree(shipped, scratch, browser) {
  assertShipped(shipped);
  const tree = fs.mkdtempSync(path.join(scratch, `tree-${browser}-`));
  // Copied file by file: the store's files are read-only, the copies are not.
  for (const file of listFiles(shipped)) {
    fs.mkdirSync(path.dirname(path.join(tree, file)), { recursive: true });
    fs.writeFileSync(path.join(tree, file), fs.readFileSync(path.join(shipped, file)));
  }
  const manifest = JSON.parse(fs.readFileSync(path.join(shipped, 'manifest.json'), 'utf8'));
  manifest.host_permissions = manifest.optional_host_permissions;
  delete manifest.optional_host_permissions;
  manifest.web_accessible_resources = [{ resources: ['driver.html', 'driver.js'], matches: ['http://*.localhost/*'] }];
  manifest.background = browser === 'chromium'
    ? { service_worker: 'test-background.js' }
    : { scripts: ['background.js', 'passkey-background.js', 'hook.js'] };
  fs.writeFileSync(path.join(tree, 'manifest.json'), JSON.stringify(manifest));
  const added = ['hook.js', 'driver.html', 'driver.js', ...(browser === 'chromium' ? ['test-background.js'] : [])];
  for (const file of added) {
    fs.copyFileSync(path.join(__dirname, file), path.join(tree, file));
  }
  fs.copyFileSync(path.join(__dirname, '..', 'witness.js'), path.join(tree, 'witness.js'));
  return tree;
}

const kpa = (...args) => execFileSync(required('KPA_BIN'), args, { encoding: 'utf8' });

// The uuid of the entry titled `title`, as kpa lists it.
function uuidOf(title) {
  const { entries } = JSON.parse(kpa('--json', 'list'));
  const entry = entries.find((each) => each.title === title);
  assert.ok(entry, `kpa lists no entry titled ${title}`);
  return entry.uuid;
}

// What the prompt's program was last asked: the question, and its data.
function lastAsked() {
  const lines = (file) => fs.readFileSync(file, 'utf8').trim().split('\n');
  const asked = required('KPA_E2E_ASKED');
  return { message: lines(asked).at(-1), data: JSON.parse(lines(`${asked}.data`).at(-1)) };
}

// The confirm prompt of passkeys: the files its program writes and reads, and
// what it was asked, as the question and its data.
const passkeyPromptFile = (name) => `${required('KPA_E2E_PASSKEY_PROMPT')}-${name}`;
const answerPasskeysWith = (mode) => fs.writeFileSync(passkeyPromptFile('mode'), mode);
const fileLines = (file) => (fs.existsSync(file) ? fs.readFileSync(file, 'utf8').split('\n').filter(Boolean) : []);
const passkeyPromptsAsked = () => {
  const data = fileLines(passkeyPromptFile('asked.data'));
  return fileLines(passkeyPromptFile('asked')).map((message, i) => ({ message, data: JSON.parse(data[i]) }));
};

const processIsAlive = (pid) => {
  try {
    process.kill(pid, 0);
    return true;
  } catch (error) {
    return error.code === 'EPERM';
  }
};

async function waitUntil(what, condition, seconds = 30) {
  for (let i = 0; i < seconds * 10; i++) {
    if (await condition()) {
      return;
    }
    await sleep(100);
  }
  assert.fail(`never ${what}`);
}

// How many times the page's `get` has reached the browser's own, which the
// test's witness counts (witness.js), and whether each call's signal has aborted.
const nativeGets = (tab) => tab.evaluate('(window.wrappedJSObject || window).__nativeGets');
const nativeSignalsAborted = (tab) => tab.evaluate(
  'JSON.stringify((window.wrappedJSObject || window).__nativeSignals.map((signal) => (signal ? signal.aborted : null)))',
).then(JSON.parse);

// Moves the tab to `target`, as a link or a script of the page does, and waits
// for the page there.
async function navigate(tab, target) {
  await tab.evaluate(`void (location.href = ${JSON.stringify(target)})`);
  await waitUntil('loaded the page', async () => {
    try {
      return (await tab.evaluate(`location.href === ${JSON.stringify(target)} && document.readyState === 'complete'`)) === true;
    } catch (error) {
      // The tab is between documents.
      return false;
    }
  });
}

// The user presses the page's sign-in button, with the tab in front.
async function pressSignIn(tab) {
  await tab.focus();
  await tab.evaluate("void document.getElementById('signin').click()");
}

// The user looks at a login page that waits for a passkey, which asked as it
// loaded: its tab is in front, and has the focus.
async function lookAt(tab) {
  await tab.focus();
  await sleep(300);
}

let messages = 0;

// What the background answers to `message`, which the popup would have sent
// about the tab showing `pageUrl`: the driver page, opened in a tab of its
// own, sends it and the test's server takes the answer.
async function ask(browser, server, pageUrl, message) {
  return drive(browser, server, pageUrl, { msg: JSON.stringify(message) });
}

// What the driver page reports for `params` (what it is to do), about the tab
// showing `pageUrl`.
async function drive(browser, server, pageUrl, params) {
  const id = String(++messages);
  const query = new URLSearchParams({ url: pageUrl, id, ...params });
  const driver = await browser.visitExtensionPage(`${browser.extensionUrl}/driver.html?${query}`);
  try {
    return await server.result(id);
  } finally {
    await driver.close();
  }
}

// The badge on the toolbar icon of the tab showing `pageUrl`: as soon as it
// shows something (`wait`), or, if it shows nothing after a quiet while,
// that (`quiet`).
function badge(browser, server, pageUrl, when) {
  return drive(browser, server, pageUrl, { badge: when });
}

// The badge the extension draws: dark text on the middle light of the password
// halo, as the browsers report the colours.
const BADGE_COLOR = [0xf2, 0x9d, 0x04, 255];
const BADGE_TEXT_COLOR = [0x1b, 0x1b, 0x1f, 255];

// The values the page's fields hold, by id, those of frames of the page's own
// origin included.
const INPUTS = `JSON.stringify((() => {
  const frames = [...document.querySelectorAll('iframe')].flatMap((frame) => {
    try { return [frame.contentDocument]; } catch (e) { return []; }
  }).filter(Boolean);
  return Object.fromEntries([document, ...frames].flatMap((doc) => [...doc.querySelectorAll('input')])
    .map((input) => [input.id, input.value]));
})())`;

const inputsOf = async (tab) => JSON.parse(await tab.evaluate(INPUTS));

// The id of the field the page has focused: after a fill, the one written last,
// where the caret is when the popup closes.
const activeOf = (tab) => tab.evaluate('document.activeElement.id');

// The logins kpa lists for the tab's page, which must be a success.
async function listed(browser, server, url) {
  const answer = await ask(browser, server, url, { type: 'logins' });
  assert.equal(answer.ok, true, JSON.stringify(answer));
  assert.equal(answer.origin, new URL(url).origin, 'the origin listed is the tab\'s');
  return answer;
}

// A pick of `login`, of the kinds the page lists as fillable.
function pick(browser, server, url, answer, login, fields) {
  return ask(browser, server, url, {
    type: 'fill',
    origin: answer.origin,
    documentId: answer.documentId,
    db: login.db,
    uuid: login.uuid,
    fields,
  });
}

const kindsOf = (answer) => answer.page.fields.map((field) => field.kind);
const titles = (answer) => answer.logins.map((login) => login.title);

// Each scenario is a page of the test and what must happen on it. `url`
// gives a page's URL on a host; `tab(name)` opens it.
const scenarios = {
  // The login form: a username and a password.
  async 'a login form'({ browser, server, url, withTab }) {
    await withTab(url('shop', 'login'), async (tab, pageUrl) => {
      const answer = await listed(browser, server, pageUrl);
      assert.deepEqual(titles(answer), ['Shop']);
      assert.deepEqual(answer.logins[0].has, ['username', 'password', 'totp']);
      assert.equal(answer.logins[0].username, 'alice');
      assert.deepEqual(answer.locked, ['work']);
      assert.deepEqual(kindsOf(answer), ['username', 'password']);

      const filled = await pick(browser, server, pageUrl, answer, answer.logins[0], ['username', 'password']);
      assert.deepEqual([filled.ok, filled.written, filled.left], [true, ['username', 'password'], []]);
      assert.deepEqual(await inputsOf(tab), { user: 'alice', pass: 'hunter2' });
      assert.equal(await activeOf(tab), 'pass', 'the password has the focus');
    });
  },

  // A username page, then a password page: one pick on each.
  async 'a username page, then a password page'({ browser, server, url, withTab }) {
    await withTab(url('shop', 'username-step'), async (tab, pageUrl) => {
      const answer = await listed(browser, server, pageUrl);
      assert.deepEqual(kindsOf(answer), ['username']);
      const filled = await pick(browser, server, pageUrl, answer, answer.logins[0], ['username']);
      assert.deepEqual([filled.ok, filled.written], [true, ['username']]);
      assert.deepEqual(await inputsOf(tab), { mail: 'alice' });
      assert.equal(await activeOf(tab), 'mail', 'the username has the focus');
    });
    await withTab(url('shop', 'password-step'), async (tab, pageUrl) => {
      const answer = await listed(browser, server, pageUrl);
      assert.deepEqual(kindsOf(answer), ['password']);
      const filled = await pick(browser, server, pageUrl, answer, answer.logins[0], ['password']);
      assert.deepEqual([filled.ok, filled.written], [true, ['password']]);
      assert.deepEqual(await inputsOf(tab), { pass: 'hunter2' });
      assert.equal(await activeOf(tab), 'pass', 'the password has the focus');
    });
  },

  // The same on a site with two logins: what the first page's pick wrote is
  // offered on the second page of the same tab, and a pick of it fills that
  // login's password, not the other's. The popup puts it first; here the
  // answer that says so is read, and the pick is the one the popup's Enter
  // makes.
  async 'a username page, then a password page, with two logins'({ browser, server, url, withTab }) {
    await withTab(url('inn', 'username-step'), async (tab, pageUrl) => {
      const first = await listed(browser, server, pageUrl);
      assert.deepEqual(titles(first).sort(), ['Inn guest', 'Inn staff']);
      assert.equal('previous' in first, false, 'nothing is picked yet');
      const staff = first.logins.find((login) => login.title === 'Inn staff');
      const filled = await pick(browser, server, pageUrl, first, staff, ['username']);
      assert.deepEqual([filled.ok, filled.written], [true, ['username']]);
      assert.deepEqual(await inputsOf(tab), { mail: 'gina' });

      const next = url('inn', 'password-step');
      await tab.evaluate(`void (location.href = ${JSON.stringify(next)})`);
      for (let i = 0; i < 100 && (await tab.evaluate("location.pathname + ' ' + document.readyState")) !== '/page/password-step.html complete'; i++) {
        await sleep(100);
      }
      const second = await listed(browser, server, next);
      assert.deepEqual(second.previous, { db: staff.db, uuid: staff.uuid });
      const again = await pick(browser, server, next, second, staff, ['password']);
      assert.deepEqual([again.ok, again.written], [true, ['password']]);
      assert.deepEqual(await inputsOf(tab), { pass: 'pw-inn-staff' });

      // The sign-in is done: nothing is offered after a password.
      assert.equal('previous' in await listed(browser, server, next), false);
    });
  },

  // A code page with one field.
  async 'a code page with one field'({ browser, server, url, withTab }) {
    await withTab(url('shop', 'code'), async (tab, pageUrl) => {
      const answer = await listed(browser, server, pageUrl);
      assert.deepEqual(kindsOf(answer), ['totp']);
      const filled = await pick(browser, server, pageUrl, answer, answer.logins[0], ['totp']);
      assert.deepEqual([filled.ok, filled.written], [true, ['totp']]);
      const { code } = await inputsOf(tab);
      assert.ok(currentCodes(SEED, DIGITS).includes(code), `${code} is not the code of the seed`);
      assert.equal(await activeOf(tab), 'code', 'the code has the focus');
    });
  },

  // A code page with a row of fields, one digit each.
  async 'a code page with a row of digit fields'({ browser, server, url, withTab }) {
    await withTab(url('shop', 'code-row'), async (tab, pageUrl) => {
      const answer = await listed(browser, server, pageUrl);
      assert.deepEqual(kindsOf(answer), ['totp']);
      const filled = await pick(browser, server, pageUrl, answer, answer.logins[0], ['totp']);
      assert.deepEqual([filled.ok, filled.written], [true, ['totp']]);
      const inputs = await inputsOf(tab);
      const code = ['c1', 'c2', 'c3', 'c4', 'c5', 'c6'].map((id) => inputs[id]).join('');
      assert.ok(currentCodes(SEED, DIGITS).includes(code), `${code} is not the code of the seed`);
      assert.equal(await activeOf(tab), 'c6', 'the last digit has the focus');
    });
  },

  // A login form in a frame of the page's own origin.
  async 'a frame of the same origin'({ browser, server, url, withTab }) {
    await withTab(url('shop', 'same-origin-frame'), async (tab, pageUrl) => {
      const answer = await listed(browser, server, pageUrl);
      assert.deepEqual(kindsOf(answer), ['username', 'password']);
      const filled = await pick(browser, server, pageUrl, answer, answer.logins[0], ['username', 'password']);
      assert.deepEqual([filled.ok, filled.written], [true, ['username', 'password']]);
      assert.deepEqual(await inputsOf(tab), { user: 'alice', pass: 'hunter2' });
    });
  },

  // The page's own form is filled, and the form of a frame of another origin
  // is never reached: it hears of no event on its fields.
  async 'a frame of another origin'({ browser, server, url, withTab }) {
    await withTab(url('shop', 'other-origin-frame'), async (tab, pageUrl) => {
      server.events.length = 0;
      const answer = await listed(browser, server, pageUrl);
      const filled = await pick(browser, server, pageUrl, answer, answer.logins[0], ['username', 'password']);
      assert.deepEqual([filled.ok, filled.written], [true, ['username', 'password']]);
      assert.deepEqual(await inputsOf(tab), { user: 'alice', pass: 'hunter2' });
      await sleep(1000);
      assert.deepEqual(server.events, [], 'the frame of another origin heard of the fill');
    });
  },

  // docs/browser.md § 4.3: an `http` page takes only `http` URLs, so a login
  // saved for an `https` site is not offered, and a fill for it is refused.
  async 'an http page for an https entry'({ browser, server, url, withTab }) {
    await withTab(url('secure', 'login'), async (tab, pageUrl) => {
      const answer = await listed(browser, server, pageUrl);
      assert.deepEqual(answer.logins, []);
      assert.deepEqual(answer.locked, ['work']);
      assert.equal(answer.page, undefined, 'the page is not looked at');

      for (const title of ['Secure', 'Shop']) {
        const refused = await ask(browser, server, pageUrl, {
          type: 'fill',
          origin: answer.origin,
          documentId: answer.documentId,
          db: 'personal',
          uuid: uuidOf(title),
          fields: ['password'],
        });
        assert.deepEqual([refused.ok, refused.error, refused.db], [false, 'not_found', 'personal'], title);
      }
      assert.deepEqual(await inputsOf(tab), { user: '', pass: '' });
    });
  },

  // A fill goes to the document the logins were listed for and no other:
  // where the browser names documents, one the page was reloaded into is
  // refused. Where it doesn't, the origin check stands in, which a reload
  // of the same page doesn't trip, and the test says so.
  async 'a fill after the page was reloaded'({ browser, server, url, withTab, note }) {
    await withTab(url('shop', 'login'), async (tab, pageUrl) => {
      const answer = await listed(browser, server, pageUrl);
      await tab.evaluate('void location.reload()');
      await sleep(500);
      for (let i = 0; i < 100 && (await tab.evaluate("document.readyState === 'complete'")) !== true; i++) {
        await sleep(100);
      }
      const filled = await pick(browser, server, pageUrl, answer, answer.logins[0], ['username', 'password']);
      if (answer.documentId === undefined) {
        note('names no document: the fill was pinned by the origin check alone');
        return;
      }
      note('names documents: the fill was pinned to the listed document');
      assert.equal(filled.ok, false, JSON.stringify(filled));
      assert.equal(filled.error, 'fill_failed');
      assert.deepEqual(await inputsOf(tab), { user: '', pass: '' }, 'the reloaded page got values');
    });
  },

  // A search finds an entry that has no URL, which no page's logins list, and
  // a pick of it fills the page: kpa is told it comes from a search, which
  // skips the URL rule and nothing else. Without that, the fill is refused.
  async 'a search finds an entry with no URL and fills it'({ browser, server, url, withTab }) {
    await withTab(url('shop', 'login'), async (tab, pageUrl) => {
      const origin = new URL(pageUrl).origin;
      const searched = await ask(browser, server, pageUrl, { type: 'search', query: 'bare', lookAtPage: true });
      assert.equal(searched.ok, true, JSON.stringify(searched));
      assert.deepEqual(searched.results.map((result) => result.title), ['Bare account']);
      const [bare] = searched.results;
      assert.equal(bare.matches_origin, false);
      assert.equal(bare.host, undefined, 'an entry with no URL has no host');
      assert.deepEqual([bare.username, bare.has], ['dana', ['username', 'password']]);
      // The search looked at the page, as it was asked to.
      assert.deepEqual(kindsOf(searched), ['username', 'password']);

      const fill = (extra) => ask(browser, server, pageUrl, {
        type: 'fill',
        origin,
        documentId: searched.documentId,
        db: bare.db,
        uuid: bare.uuid,
        fields: ['username', 'password'],
        ...extra,
      });
      const refused = await fill({});
      assert.deepEqual([refused.ok, refused.error], [false, 'not_found'], 'a fill that isn\'t from a search');
      assert.deepEqual(await inputsOf(tab), { user: '', pass: '' });

      const filled = await fill({ fromSearch: true });
      assert.deepEqual([filled.ok, filled.written, filled.left], [true, ['username', 'password'], []]);
      assert.deepEqual(await inputsOf(tab), { user: 'dana', pass: 'pw-bare' });
    });
  },

  // A locked database is unlocked from the popup, on screen: the prompt says
  // which database and which site, and the page's logins are listed after.
  async 'a locked database unlocked from the popup'({ browser, server, url, withTab }) {
    await withTab(url('work', 'login'), async (tab, pageUrl) => {
      const before = await listed(browser, server, pageUrl);
      assert.deepEqual(before.logins, []);
      assert.deepEqual(before.locked, ['work']);

      const unlocked = await ask(browser, server, pageUrl, { type: 'unlock', db: 'work' });
      assert.deepEqual(unlocked, { v: 3, ok: true });
      const asked = lastAsked();
      assert.equal(asked.message, 'Unlock database work to find a login for work.localhost?');
      assert.deepEqual(asked.data, { v: 1, database: 'work', site: 'work.localhost' });

      const after = await listed(browser, server, pageUrl);
      assert.deepEqual(titles(after), ['Work shop']);
      assert.deepEqual(after.locked, []);
      const filled = await pick(browser, server, pageUrl, after, after.logins[0], ['username', 'password']);
      assert.deepEqual([filled.ok, filled.written], [true, ['username', 'password']]);
      assert.deepEqual(await inputsOf(tab), { user: 'carol', pass: 'pw-work' });
    });
    // Back as it was, for the next browser.
    kpa('lock', 'work');
  },

  // The badge. With the optional hosts allowed (the test tree grants them) the
  // content script runs in every page the browser loads, and the toolbar icon
  // shows how many logins kpa has for a page that has a login form.
  async 'the badge counts the logins of a page with a login form'({ browser, server, url, withTab }) {
    await withTab(url('shop', 'login'), async (tab, pageUrl) => {
      const shown = await badge(browser, server, pageUrl, 'wait');
      assert.deepEqual(shown, { text: '1', color: BADGE_COLOR, textColor: BADGE_TEXT_COLOR });
    });
  },

  // kpa has logins for the site, but the page has no login form: kpa isn't
  // asked, and nothing is shown.
  async 'no badge for a page without a login form'({ browser, server, url, withTab }) {
    await withTab(url('shop', 'no-form'), async (tab, pageUrl) => {
      assert.equal((await badge(browser, server, pageUrl, 'quiet')).text, '');
    });
  },

  // The page has a login form, but kpa has no login for the site (an http page
  // for an https entry): nothing is shown.
  async 'no badge for a site kpa has no login for'({ browser, server, url, withTab }) {
    await withTab(url('secure', 'login'), async (tab, pageUrl) => {
      assert.equal((await badge(browser, server, pageUrl, 'quiet')).text, '');
    });
  },

  // A form that arrives after the page has loaded is found.
  async 'a login form that arrives late'({ browser, server, url, withTab }) {
    await withTab(url('shop', 'login-late'), async (tab, pageUrl) => {
      assert.equal((await badge(browser, server, pageUrl, 'quiet')).text, '');
      await tab.evaluate('void document.body.click()');
      assert.equal((await badge(browser, server, pageUrl, 'wait')).text, '1');
    });
  },

  // A tab that moves to a page without a login form loses its badge.
  async 'the badge goes when the tab moves to a page without a login form'({ browser, server, url, withTab }) {
    await withTab(url('shop', 'login'), async (tab, pageUrl) => {
      assert.equal((await badge(browser, server, pageUrl, 'wait')).text, '1');
      const next = url('shop', 'no-form');
      await tab.evaluate(`void (location.href = ${JSON.stringify(next)})`);
      for (let i = 0; i < 100 && (await tab.evaluate("location.pathname + ' ' + document.readyState")) !== '/page/no-form.html complete'; i++) {
        await sleep(100);
      }
      assert.equal((await badge(browser, server, next, 'quiet')).text, '');
    });
  },

  // A locked database adds nothing to the count and prompts for nothing;
  // unlocking it from the popup adds its logins.
  async 'a locked database adds nothing until it is unlocked'({ browser, server, url, withTab }) {
    await withTab(url('work', 'login'), async (tab, pageUrl) => {
      const asked = () => (fs.existsSync(required('KPA_E2E_ASKED')) ? fs.readFileSync(required('KPA_E2E_ASKED'), 'utf8') : '');
      const askedBefore = asked();
      assert.equal((await badge(browser, server, pageUrl, 'quiet')).text, '');
      assert.equal(asked(), askedBefore, 'a prompt was raised');

      const unlocked = await ask(browser, server, pageUrl, { type: 'unlock', db: 'work' });
      assert.deepEqual(unlocked, { v: 3, ok: true });
      assert.equal((await badge(browser, server, pageUrl, 'wait')).text, '1');
    });
    // Back as it was, for the next browser.
    kpa('lock', 'work');
  },

  // Passkeys. A page's "sign in with a passkey" button asks the browser for a
  // passkey for its own host. The page script takes the request, kpa asks on
  // screen, and the page gets an assertion that its server checks against the
  // passkey it holds: the server is the second opinion on what kpa signed.
  async 'a passkey sign-in from a page\'s button'({ browser, server, url, withTab }) {
    answerPasskeysWith('allow');
    const asked = passkeyPromptsAsked().length;
    const verdicts = server.verdicts.length;
    await withTab(`${url('pass', 'passkey-login')}?key=signin`, async (tab) => {
      await pressSignIn(tab);
      assert.deepEqual(await server.result('signin'), { signedIn: { ok: true } });
      assert.equal(await nativeGets(tab), 0, 'the browser\'s own `get` was not called');
    });
    assert.deepEqual(server.verdicts.slice(verdicts), [{ host: 'pass.localhost', ok: true }]);
    const prompts = passkeyPromptsAsked().slice(asked);
    assert.equal(prompts.length, 1, 'kpa asked once');
    assert.equal(prompts[0].message, 'Approve sign-in to pass.localhost as "alice"?');
    assert.deepEqual(prompts[0].data, {
      v: 1,
      database: 'personal',
      site: 'pass.localhost',
      accounts: [{ name: 'alice', database: 'personal' }],
    });
  },

  // A deny is the error WebAuthn gives for a user who declines, and the site is
  // never given an assertion.
  async 'a passkey sign-in that is denied'({ browser, server, url, withTab }) {
    answerPasskeysWith('deny');
    const asked = passkeyPromptsAsked().length;
    const verdicts = server.verdicts.length;
    await withTab(`${url('pass', 'passkey-login')}?key=denied`, async (tab) => {
      await pressSignIn(tab);
      assert.deepEqual(await server.result('denied'), { error: 'NotAllowedError' });
      assert.equal(await nativeGets(tab), 0, 'the browser\'s own `get` was not called');
    });
    assert.equal(passkeyPromptsAsked().length, asked + 1, 'kpa asked');
    assert.equal(server.verdicts.length, verdicts, 'the site was given nothing to check');
    answerPasskeysWith('allow');
  },

  // The passkey is in `work`, which is locked. The unlock that left kpa knowing
  // `work` holds a passkey for the site is done here, from the CLI, as it was
  // done at the desk; once `work` is locked again, the button's request is kpa's:
  // it asks for `work`'s password on screen, the password prompt's script answers
  // it, the confirm prompt's script allows the sign-in, and the site checks the
  // assertion as it does for a database that was unlocked. The prompts are asked
  // in that order, each once.
  async 'a passkey sign-in with a database unlocked on demand'({ browser, server, url, withTab }) {
    kpa('unlock', 'work');
    kpa('lock', 'work');
    answerPasskeysWith('allow');
    const unlocks = fileLines(required('KPA_E2E_ASKED')).length;
    const asked = passkeyPromptsAsked().length;
    const verdicts = server.verdicts.length;
    try {
      await withTab(`${url('lock', 'passkey-login')}?key=on-demand`, async (tab) => {
        await pressSignIn(tab);
        assert.deepEqual(await server.result('on-demand'), { signedIn: { ok: true } });
        assert.equal(await nativeGets(tab), 0, 'the browser\'s own `get` was not called');
      });
      assert.deepEqual(server.verdicts.slice(verdicts), [{ host: 'lock.localhost', ok: true }]);
      assert.equal(fileLines(required('KPA_E2E_ASKED')).length, unlocks + 1, 'kpa asked for the password once');
      assert.deepEqual(lastAsked(), {
        message: 'Unlock database work to sign in to lock.localhost?',
        data: { v: 1, database: 'work', site: 'lock.localhost' },
      });
      const prompts = passkeyPromptsAsked().slice(asked);
      assert.equal(prompts.length, 1, 'kpa asked for the approval once');
      assert.equal(prompts[0].message, 'Approve sign-in to lock.localhost as "carol"?');
      assert.deepEqual(prompts[0].data, {
        v: 1,
        database: 'work',
        site: 'lock.localhost',
        accounts: [{ name: 'carol', database: 'work' }],
      });
    } finally {
      // Back as it was, for the next scenario.
      kpa('lock', 'work');
    }
  },

  // kpa has no passkey for the site: it raises no prompt, and the request is the
  // browser's own `get`, which the test's witness counts (witness.js). The
  // browser has no security key to answer it in the test, so it waits.
  async 'a site kpa has no passkey for is left to the browser'({ browser, server, url, withTab }) {
    answerPasskeysWith('allow');
    const asked = passkeyPromptsAsked().length;
    await withTab(`${url('nopass', 'passkey-login')}?key=left`, async (tab) => {
      assert.equal(await nativeGets(tab), 0, 'the browser\'s own `get` is not called before the page asks');
      await pressSignIn(tab);
      await waitUntil('reached the browser\'s own `get`', async () => (await nativeGets(tab)) === 1);
    });
    assert.equal(passkeyPromptsAsked().length, asked, 'kpa raised no prompt');
  },

  // The user's answer `Use another authenticator` is the browser's own `get`,
  // as kpa having no passkey is: nothing is signed.
  async 'a sign-in answered with another authenticator is left to the browser'({ browser, server, url, withTab }) {
    answerPasskeysWith('another');
    const asked = passkeyPromptsAsked().length;
    const verdicts = server.verdicts.length;
    try {
      await withTab(`${url('pass', 'passkey-login')}?key=another`, async (tab) => {
        await pressSignIn(tab);
        await waitUntil('reached the browser\'s own `get`', async () => (await nativeGets(tab)) === 1);
      });
    } finally {
      answerPasskeysWith('allow');
    }
    assert.equal(passkeyPromptsAsked().length, asked + 1, 'kpa asked');
    assert.equal(server.verdicts.length, verdicts, 'nothing was signed');
  },

  // A site's id that isn't the page's host or a parent domain of it is one kpa
  // doesn't serve: it answers `site_mismatch`, raises no prompt, and the request
  // is the browser's own.
  async 'a site id that is not the page\'s is left to the browser'({ browser, server, url, withTab }) {
    answerPasskeysWith('allow');
    const asked = passkeyPromptsAsked().length;
    await withTab(`${url('pass', 'passkey-login')}?key=mismatch&site=example.com`, async (tab) => {
      await pressSignIn(tab);
      await waitUntil('reached the browser\'s own `get`', async () => (await nativeGets(tab)) === 1);
    });
    assert.equal(passkeyPromptsAsked().length, asked, 'kpa raised no prompt');
  },

  // A login page that waits for a passkey, as its page loads, for a site whose
  // override sets `autofill`: it has the browser's own request at once, as it
  // asked, kpa asks on screen as it does for the site's button, and the page
  // gets an assertion that its server checks against the passkey it holds. The
  // browser's request is ended when kpa signs the page in.
  async 'a login page that waits for a passkey is signed in where autofill is on'({ browser, server, url, withTab }) {
    answerPasskeysWith('allow');
    const asked = passkeyPromptsAsked().length;
    const verdicts = server.verdicts.length;
    await withTab(`${url('pass', 'passkey-waiting')}?key=waiting`, async (tab) => {
      await lookAt(tab);
      assert.deepEqual(await server.result('waiting'), { signedIn: { ok: true } });
      assert.equal(await nativeGets(tab), 1, 'the browser\'s own request was made once');
      assert.deepEqual(await nativeSignalsAborted(tab), [true], 'and ended when kpa signed the page in');
    });
    assert.deepEqual(server.verdicts.slice(verdicts), [{ host: 'pass.localhost', ok: true }]);
    const prompts = passkeyPromptsAsked().slice(asked);
    assert.equal(prompts.length, 1, 'kpa asked once');
    assert.equal(prompts[0].message, 'Approve sign-in to pass.localhost as "alice"?');
    assert.deepEqual(prompts[0].data, {
      v: 1,
      database: 'personal',
      site: 'pass.localhost',
      accounts: [{ name: 'alice', database: 'personal' }],
    });
  },

  // A site whose override doesn't set `autofill` is left to the browser: kpa
  // raises no prompt, the page gets nothing from it, and the browser's own request
  // is still the page's.
  async 'a login page that waits for a passkey is left to the browser where autofill is off'({ browser, server, url, withTab }) {
    answerPasskeysWith('allow');
    const asked = passkeyPromptsAsked().length;
    const unlocks = fileLines(required('KPA_E2E_ASKED')).length;
    const verdicts = server.verdicts.length;
    await withTab(`${url('plain', 'passkey-waiting')}?key=plain`, async (tab) => {
      await lookAt(tab);
      await sleep(3000);
      assert.equal(await nativeGets(tab), 1, 'the browser has the page\'s request');
      assert.deepEqual(await nativeSignalsAborted(tab), [false], 'and it is still up');
    });
    assert.equal(passkeyPromptsAsked().length, asked, 'kpa raised no prompt');
    assert.equal(fileLines(required('KPA_E2E_ASKED')).length, unlocks, 'kpa asked for no password');
    assert.equal(server.verdicts.length, verdicts, 'the site was given nothing to check');
  },

  // A deny is the user's answer to a page they didn't ask: the page keeps the
  // browser's request, learns nothing, and kpa doesn't ask again.
  async 'a login page that waits for a passkey still waits after a deny'({ browser, server, url, withTab }) {
    answerPasskeysWith('deny');
    const asked = passkeyPromptsAsked().length;
    const verdicts = server.verdicts.length;
    try {
      await withTab(`${url('pass', 'passkey-waiting')}?key=waiting-denied`, async (tab) => {
        await lookAt(tab);
        await waitUntil('asked for the passkey', () => passkeyPromptsAsked().length > asked);
        await sleep(3000);
        assert.equal(passkeyPromptsAsked().length, asked + 1, 'kpa asked once');
        assert.equal(await nativeGets(tab), 1);
        assert.deepEqual(await nativeSignalsAborted(tab), [false], 'the browser\'s request is still the page\'s');
        await assert.rejects(server.result('waiting-denied', 1), /posted nothing/, 'the page was told nothing');
      });
    } finally {
      answerPasskeysWith('allow');
    }
    assert.equal(server.verdicts.length, verdicts, 'the site was given nothing to check');
  },

  // The passkey is in `work`, which is locked: kpa asks for its password on
  // screen as the page that waits is looked at, then for the approval, then the
  // site checks the assertion.
  async 'a login page that waits for a passkey unlocks a database on demand'({ browser, server, url, withTab }) {
    kpa('unlock', 'work');
    kpa('lock', 'work');
    answerPasskeysWith('allow');
    const unlocks = fileLines(required('KPA_E2E_ASKED')).length;
    const asked = passkeyPromptsAsked().length;
    const verdicts = server.verdicts.length;
    try {
      await withTab(`${url('lock', 'passkey-waiting')}?key=waiting-on-demand`, async (tab) => {
        await lookAt(tab);
        assert.deepEqual(await server.result('waiting-on-demand'), { signedIn: { ok: true } });
      });
      assert.deepEqual(server.verdicts.slice(verdicts), [{ host: 'lock.localhost', ok: true }]);
      assert.equal(fileLines(required('KPA_E2E_ASKED')).length, unlocks + 1, 'kpa asked for the password once');
      assert.deepEqual(lastAsked(), {
        message: 'Unlock database work to sign in to lock.localhost?',
        data: { v: 1, database: 'work', site: 'lock.localhost' },
      });
      assert.equal(passkeyPromptsAsked().length, asked + 1, 'kpa asked for the approval once');
    } finally {
      kpa('lock', 'work');
    }
  },

  // A page that is navigated away from, to a page of its own origin and to one
  // of another, ends the prompt, as a browser ends its own: kpa kills the
  // program, and the tab's next page can sign in. (A page the browser keeps for
  // its Back button doesn't go, and has to end its request all the same.)
  async 'a page navigated away from ends the prompt, and the tab can sign in again'({ browser, server, url }) {
    for (const [name, between] of [['same', null], ['cross', url('nopass', 'passkey-login')]]) {
      answerPasskeysWith('hold');
      fs.rmSync(passkeyPromptFile('pid'), { force: true });
      const verdicts = server.verdicts.length;
      const tab = await browser.visit(`${url('pass', 'passkey-login')}?key=held-${name}`);
      try {
        try {
          await pressSignIn(tab);
          await waitUntil('wrote its process id', () => fileLines(passkeyPromptFile('pid')).length > 0);
        } finally {
          answerPasskeysWith('allow');
        }
        const pid = Number(fileLines(passkeyPromptFile('pid'))[0]);
        assert.equal(processIsAlive(pid), true, `${name}: the prompt is up while the page is`);
        await navigate(tab, `${between || url('pass', 'passkey-login')}?key=moved-${name}`);
        await waitUntil('killed the prompt', () => !processIsAlive(pid));
        assert.equal(server.verdicts.length, verdicts, `${name}: nothing was signed`);
        // The tab's next page signs in.
        await navigate(tab, `${url('pass', 'passkey-login')}?key=next-${name}`);
        await pressSignIn(tab);
        assert.deepEqual(await server.result(`next-${name}`), { signedIn: { ok: true } }, name);
      } finally {
        await tab.close();
      }
    }
  },

  // A tab that closes while the prompt is up ends the prompt: kpa kills the
  // program, and nothing is signed.
  async 'a closed tab ends the prompt'({ browser, server, url }) {
    answerPasskeysWith('hold');
    fs.rmSync(passkeyPromptFile('pid'), { force: true });
    const asked = passkeyPromptsAsked().length;
    const verdicts = server.verdicts.length;
    const tab = await browser.visit(`${url('pass', 'passkey-login')}?key=closed`);
    try {
      await pressSignIn(tab);
      await waitUntil('asked for the passkey', () => passkeyPromptsAsked().length > asked);
      await waitUntil('wrote its process id', () => fileLines(passkeyPromptFile('pid')).length > 0);
    } catch (error) {
      await tab.close();
      answerPasskeysWith('allow');
      throw error;
    }
    const pid = Number(fileLines(passkeyPromptFile('pid'))[0]);
    assert.equal(processIsAlive(pid), true, 'the prompt is up while the tab is open');
    await tab.close();
    try {
      await waitUntil('killed the prompt', () => !processIsAlive(pid));
    } finally {
      answerPasskeysWith('allow');
    }
    assert.equal(server.verdicts.length, verdicts, 'nothing was signed');
  },
};

async function runBrowser(browser, server, hosts) {
  const failures = [];
  // The background registers the content script as the extension starts; the
  // pages opened from here on get it.
  const started = `http://${hosts.shop}:${server.port}/page/login.html`;
  assert.deepEqual(
    await drive(browser, server, started, { registered: '1' }),
    ['kpa-passkey-page', 'kpa-passkey-relay', 'kpa-watch'],
  );
  const url = (host, page) => `http://${hosts[host]}:${server.port}/page/${page}.html`;
  const withTab = async (pageUrl, use) => {
    const tab = await browser.visit(pageUrl);
    try {
      return await use(tab, pageUrl);
    } finally {
      await tab.close();
    }
  };
  for (const [name, scenario] of Object.entries(scenarios)) {
    const notes = [];
    try {
      await scenario({ browser, server, url, withTab, note: (text) => notes.push(text) });
      console.log(`ok     ${browser.name}: ${name}${notes.length ? ` (${notes.join('; ')})` : ''}`);
    } catch (error) {
      failures.push(`${browser.name}: ${name}: ${error.message}`);
      console.log(`FAILED ${browser.name}: ${name}: ${error.message}`);
      // The next scenario starts from a locked `work`, as it expects.
      try { kpa('lock', 'work'); } catch (ignored) { /* already locked */ }
    }
  }
  return failures;
}

async function main() {
  const scratch = fs.mkdtempSync(path.join(os.tmpdir(), 'kpa-e2e-'));
  const server = await startServer({ passkeys: JSON.parse(fs.readFileSync(required('KPA_E2E_PASSKEYS'), 'utf8')) });
  const hosts = {
    shop: 'shop.localhost',
    secure: 'secure.localhost',
    work: 'work.localhost',
    inn: 'inn.localhost',
    pass: 'pass.localhost',
    lock: 'lock.localhost',
    nopass: 'nopass.localhost',
    plain: 'plain.localhost',
  };
  const pageBase = `http://${hosts.shop}:${server.port}`;
  const starts = [
    ['chromium', () => startChromium({
      binary: required('KPA_TEST_CHROMIUM'),
      tree: testTree(required('KPA_TREE_CHROMIUM'), scratch, 'chromium'),
      profile: path.join(scratch, 'chromium-profile'),
    })],
    ['firefox', () => startFirefox({
      binary: required('KPA_TEST_FIREFOX'),
      tree: testTree(required('KPA_TREE_FIREFOX'), scratch, 'firefox'),
      profile: path.join(scratch, 'firefox-profile'),
      pageBase,
    })],
  ];

  const failures = [];
  for (const [name, start] of starts) {
    const began = Date.now();
    let browser;
    try {
      browser = await start();
      browser.pageBase = pageBase;
      failures.push(...await runBrowser(browser, server, hosts));
    } catch (error) {
      failures.push(`${name}: ${error.message}`);
      console.log(`FAILED ${name}: ${error.message}`);
    } finally {
      if (browser) {
        await browser.stop();
      }
    }
    console.log(`${name}: ${Math.round((Date.now() - began) / 1000)}s`);
  }
  server.server.close();
  fs.rmSync(scratch, { recursive: true, force: true });
  if (failures.length > 0) {
    console.log(`\n${failures.length} failed:\n${failures.join('\n')}`);
    process.exit(1);
  }
  console.log(`\nall ${Object.keys(scenarios).length} scenarios pass in both browsers`);
}

main().catch((error) => {
  console.error(error);
  process.exit(1);
});
