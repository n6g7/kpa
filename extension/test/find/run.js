// Runs find.js, as the background injects it, on every test page in headless
// Chromium and Firefox, and checks the fields each outlines. It also checks
// what the content script says of each page: whether it has a login form.
//
// The browsers and the extension's trees come from the environment:
//   KPA_TEST_CHROMIUM, KPA_TEST_FIREFOX: the browsers' executables;
//   KPA_TREE_CHROMIUM, KPA_TREE_FIREFOX: each browser's extension tree.
//
// A tree is loaded as it ships, plus two things for the test: the host
// permissions the shipped manifest lists as optional, granted, which stands in
// for the toolbar click that grants a tab's access and for the user allowing
// the extension to look at every page in its settings (a browser's prompt for
// that can't be answered here), and the driver page that injects the scripts.
// The driver page is web-accessible, for the browser that can only reach it
// from a web page.
//
// With the hosts granted the background registers the content script, which
// the browser then runs in every test page on its own. The check asks it, for
// each page, whether it has found a login form, and checks that it changed
// nothing in the page: the server's pages record every change made to them
// once they are parsed.
//
// The test tree's background also tells the server each time it opens a
// connection to the native messaging host, which is each time it asks kpa. A
// page that dispatches the events the content script listens to as fast as it
// can must make it ask no more than about twice a second.

const assert = require('node:assert/strict');
const { isDeepStrictEqual } = require('node:util');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { startChromium } = require('./chromium');
const { startFirefox } = require('./firefox');
const { pages, BURST_MS } = require('./pages');
const { startServer } = require('./server');

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

function required(name) {
  if (!process.env[name]) {
    throw new Error(`${name} is not set`);
  }
  return process.env[name];
}

// Copies the files under `from` into `to` as new, writable files: the shipped
// tree is read-only.
function copyTree(from, to) {
  for (const entry of fs.readdirSync(from, { withFileTypes: true })) {
    const source = path.join(from, entry.name);
    const target = path.join(to, entry.name);
    if (entry.isDirectory()) {
      fs.mkdirSync(target);
      copyTree(source, target);
    } else {
      fs.writeFileSync(target, fs.readFileSync(source));
    }
  }
}

// The code put before the test tree's background: it tells the server at
// `base` each time the background opens a native messaging connection. No host
// is installed, so the connection ends at once, and what is counted is what
// the extension would have asked kpa.
const countAsks = (base) => `(() => {
  const connect = chrome.runtime.connectNative.bind(chrome.runtime);
  chrome.runtime.connectNative = (name) => {
    fetch(${JSON.stringify(`${base}/asked`)}, { mode: 'no-cors' }).catch(() => {});
    return connect(name);
  };
})();
`;

// The shipped tree with the test's additions, in a directory of its own.
function testTree(shipped, scratch, pageBase) {
  const tree = fs.mkdtempSync(path.join(scratch, 'tree-'));
  copyTree(shipped, tree);
  const background = path.join(tree, 'background.js');
  fs.writeFileSync(background, countAsks(pageBase) + fs.readFileSync(background, 'utf8'));
  const manifest = JSON.parse(fs.readFileSync(path.join(shipped, 'manifest.json'), 'utf8'));
  manifest.host_permissions = manifest.optional_host_permissions;
  delete manifest.optional_host_permissions;
  manifest.web_accessible_resources = [{ resources: ['driver.html', 'driver.js'], matches: ['http://localhost/*'] }];
  fs.writeFileSync(path.join(tree, 'manifest.json'), JSON.stringify(manifest));
  for (const file of ['driver.html', 'driver.js']) {
    fs.copyFileSync(path.join(__dirname, file), path.join(tree, file));
  }
  return tree;
}

// What the driver page reports once the script has run, with the driver's tab
// still open over the test page, as the popup is.
async function withDriver(browser, server, pageUrl, page, use) {
  const query = new URLSearchParams({
    url: pageUrl,
    ...(page.reducedMotion && { reducedMotion: '1' }),
    ...(page.fill && { fill: JSON.stringify(page.fill) }),
  });
  const driver = await browser.visitExtensionPage(`${browser.extensionUrl}/driver.html?${query}`);
  try {
    return await use(await server.result(pageUrl));
  } finally {
    await driver.close();
  }
}

// What the driver page reports for `params` (what it is to do), about the tab
// showing `pageUrl`.
async function drive(browser, server, pageUrl, params) {
  const query = new URLSearchParams({ url: pageUrl, ...params });
  const driver = await browser.visitExtensionPage(`${browser.extensionUrl}/driver.html?${query}`);
  try {
    return await server.result(pageUrl);
  } finally {
    await driver.close();
  }
}

// What the driver page reports of the content script's answer in the tab
// showing the test page, with the tab's id: the first answer, or the first
// that is `until`.
async function watchedAnswer(browser, server, pageUrl, until) {
  const output = await drive(browser, server, pageUrl, {
    mode: 'watch',
    ...(until !== undefined && { until: String(until) }),
  });
  assert.equal(output.error, undefined, output.error);
  return { present: output.watched.present, tabId: output.tabId };
}

// The ids of the content scripts the background has registered, once it has,
// or null if it hasn't after `seconds`.
async function registeredScripts(browser, server, pageBase, seconds = 10) {
  const output = await drive(browser, server, `${pageBase}/page/registered`, {
    mode: 'registered',
    wait: String(seconds),
  });
  return output.error === undefined ? output.registered : null;
}

// Waits until the background has registered the content script, so that the
// pages opened next get it.
async function waitForRegistration(browser, server, pageBase) {
  assert.deepEqual(await registeredScripts(browser, server, pageBase), ['kpa-watch']);
}

// What the content script is to say of a page: whether it has a login form,
// which is any form with a field a pick fills, whichever field the user has
// focused. A page says otherwise in `watch.before` when that differs from what
// is outlined, and in `watch.after` what it is to say once the test has made
// the page change.
function watchExpectation(page) {
  const fills = ['username', 'password', 'totp'].some((kind) => page.expect[kind]);
  const watch = page.watch || {};
  return { before: watch.before === undefined ? fills : watch.before, after: watch.after };
}

// The changes a page recorded in itself since it was parsed (the server's
// pages observe themselves).
const PAGE_CHANGES = 'JSON.stringify((window.wrappedJSObject || window).__changes)';

async function checkWatch(browser, server, page, pageUrl, tab) {
  const { before, after } = watchExpectation(page);
  // A page the content script is to find a form in is waited for: a frame
  // loads after the script has first looked, and the script looks again.
  const first = await watchedAnswer(browser, server, pageUrl, before ? true : undefined);
  assert.equal(first.present, before, 'the content script\'s answer');
  // The page that changes when told to is the only one that records changes,
  // its own; the content script writes nothing.
  let ownChanges = 0;
  if (after !== undefined) {
    await tab.evaluate('void document.body.click()');
    const followed = await watchedAnswer(browser, server, pageUrl, after);
    assert.equal(followed.present, after, 'the content script\'s answer after the page changed');
    ownChanges = page.watch.ownChanges;
  }
  const changes = JSON.parse(await tab.evaluate(PAGE_CHANGES));
  assert.equal(changes.length, ownChanges, `the page recorded changes: ${changes}`);
}

// How many events the page dispatched itself.
const DISPATCHED = 'JSON.stringify((window.wrappedJSObject || window).__dispatched)';

// How long the check lets the extension go on after the page's last event.
const BURST_TAIL_MS = 1500;

// A page that dispatches the events the content script listens to, itself, as
// fast as it can for `BURST_MS` can't make the extension ask kpa more than about
// twice a second. Only the asks after the click count. The page's own load, and
// the tabs the test opened and closed before, have made theirs by the time it
// starts, and the test brings no tab to the front meanwhile, which would make
// a real one.
async function checkBurst(server, tab) {
  await sleep(BURST_TAIL_MS);
  const before = server.asked();
  assert.ok(before >= 1, 'the test\'s count works: the page\'s login form made the extension ask kpa');
  await tab.evaluate('void document.body.click()');
  await sleep(BURST_MS + BURST_TAIL_MS);
  const asked = server.asked() - before;
  const dispatched = JSON.parse(await tab.evaluate(DISPATCHED));
  assert.ok(dispatched >= 90, `the page dispatched ${dispatched} events, which is too few to test with`);
  const seconds = (BURST_MS + BURST_TAIL_MS) / 1000;
  assert.ok(asked <= 2 * seconds + 1, `${dispatched} events made the extension ask kpa ${asked} times in ${seconds} s`);
}

// The ids of the fields outlined, by kind.
function outlinedIds(fields, kind) {
  return fields.filter((field) => field.kind === kind).map((field) => field.id);
}

function check(page, output) {
  assert.equal(output.error, undefined, output.error);
  const { expect } = page;
  assert.equal(output.found.signup, Boolean(expect.signup), 'signup');
  assert.deepEqual(outlinedIds(output.fields, 'username'), [expect.username].filter(Boolean), 'username');
  assert.deepEqual(outlinedIds(output.fields, 'password'), [expect.password].filter(Boolean), 'password');
  assert.deepEqual(outlinedIds(output.fields, 'totp'), expect.totp || [], 'totp');

  const kinds = ['username', 'password', 'totp'].filter((kind) => outlinedIds(output.fields, kind).length > 0);
  assert.deepEqual(output.found.fields.map((field) => field.kind), kinds, 'the kinds reported');
  assert.ok(output.found.fields.every((field) => /^#[0-9a-f]{6}$/.test(field.color)), 'colours');

  // The outlines are set `!important`, drawn inside the border, with a halo
  // that turns unless the user asked for less motion.
  for (const field of output.fields) {
    assert.deepEqual(field.priorities, Array(4).fill('important'), `${field.id} priorities`);
    assert.equal(field.offset, '-2px', `${field.id} offset`);
    assert.equal(field.shadow, true, `${field.id} has a halo`);
    assert.equal(field.turns, !page.reducedMotion, `${field.id} turns unless motion is reduced`);
  }
  assert.deepEqual(output.foundAgain, output.found, 'a second run finds the same');
}

// The values the page's fields hold, the changes a framework's tracking saw
// and the events each field got, as the page's own scripts see them.
const PAGE_STATE = `JSON.stringify((() => {
  const page = window.wrappedJSObject || window;
  const frames = [...document.querySelectorAll('iframe')].map((frame) => frame.contentDocument);
  const inputs = [document, ...frames].flatMap((doc) => [...doc.querySelectorAll('input')]);
  return {
    inputs: Object.fromEntries(inputs.map((input) => [input.id, input.value])),
    model: page.__model,
    log: page.__log,
    active: document.activeElement.id || document.activeElement.tagName,
  };
})())`;

const TYPING = ['focus', 'input', 'change', 'blur'];

// What fill.js wrote, which kinds it left alone, and what the page saw.
async function checkFill(expect, filled, tab) {
  if (expect.moved) {
    // The browser refuses the injection, or delivers it to the old document,
    // which it may keep for the Back button; either way the page that replaced
    // it, which the checks below read, gets nothing.
    assert.ok(filled.refused || filled.written, 'the fill is refused or goes to the old document');
  } else {
    assert.equal(filled.refused, undefined, filled.refused);
    assert.deepEqual(filled.written, expect.written, 'written');
    assert.deepEqual(filled.left, expect.left, 'left alone');
  }
  const state = JSON.parse(await tab.evaluate(PAGE_STATE));
  assert.deepEqual(state.inputs, expect.inputs, 'the values the fields hold');
  if (expect.model) {
    assert.deepEqual(state.model, expect.model, 'the changes a framework sees');
    const events = (state.log || []);
    // The field written last keeps the focus: it isn't blurred. Once the page's
    // window has the focus back, which the browser may give it before the page
    // is read, it is focused again for real, and says so.
    const last = expect.typed.at(-1);
    for (const id of expect.typed) {
      const own = events.filter((event) => event.startsWith(`${id}:`));
      if (id === last) {
        assert.deepEqual(own.slice(0, 3), TYPING.slice(0, 3).map((type) => `${id}:${type}`), `${id} gets the events of typing, but the blur`);
        assert.ok(own.slice(3).every((event) => event === `${id}:focus`), `${id} is not blurred: ${own}`);
      } else {
        assert.deepEqual(own, TYPING.map((type) => `${id}:${type}`), `${id} gets the events of typing, in order`);
      }
    }
    assert.equal(state.active, last || 'BODY', 'the field written last is the active element');
    const typed = new Set(events.map((event) => event.split(':')[0]));
    assert.deepEqual([...typed].sort(), [...expect.typed].sort(), 'only the fields filled got events');
  }
}

// The inline style of every element of the page that has an id.
const INLINE_STYLES = "JSON.stringify(Object.fromEntries([...document.querySelectorAll('[id]')]"
  + '.map((element) => [element.id, element.style.cssText])))';

// The outlines are on the page (the driver reported them); the focus goes
// back to it, as when the popup closes; they go, and the styles are as they
// were.
async function checkOutlinesGo(tab, before, changedByTheTest = []) {
  // The fields the test itself changed in the page are left out.
  const without = (styles) => Object.fromEntries(Object.entries(styles).filter(([id]) => !changedByTheTest.includes(id)));
  await tab.focus();
  let after;
  for (let i = 0; i < 50 && !after; i++) {
    const styles = JSON.parse(await tab.evaluate(INLINE_STYLES));
    after = isDeepStrictEqual(without(styles), without(before)) ? styles : null;
    if (!after) {
      await sleep(100);
    }
  }
  assert.ok(after, 'the page\'s own styles are put back when it gets the focus back');
  assert.equal(
    await tab.evaluate('document.getAnimations().length'),
    0,
    'the halo ends when the page gets the focus back',
  );
}

// Everything the test checks of one page, in a tab of its own.
async function checkPage(browser, server, name, page) {
  const pageUrl = `${browser.pageBase}/page/${name}.html${page.focus ? '#focus' : ''}`;
  const tab = await browser.visit(pageUrl);
  try {
    await checkWatch(browser, server, page, pageUrl, tab);
    if (page.burst) {
      await checkBurst(server, tab);
    }
    await withDriver(browser, server, pageUrl, page, async (output) => {
      check(page, output);
      if (page.fill) {
        await checkFill(page.fill.expect, output.filled, tab);
      }
      const { hide, remove } = (page.fill && page.fill.between) || {};
      await checkOutlinesGo(tab, output.before, [hide, remove].filter(Boolean));
    });
  } finally {
    await tab.close();
  }
}

// What Firefox's Marionette says when a script it runs in a page is cut short,
// which happened to one page of a long run now and then, the pages after it
// passing. It isn't a verdict on the page, so the page is checked once more,
// in a new tab.
const CUT_SHORT = /NS_ERROR_OUT_OF_MEMORY/;

async function runBrowser(browser, server, names) {
  const failures = [];
  for (const name of names) {
    for (let attempt = 1; ; attempt++) {
      try {
        await checkPage(browser, server, name, pages[name]);
        console.log(`ok     ${browser.name}: ${name}`);
      } catch (error) {
        if (attempt === 1 && CUT_SHORT.test(error.message)) {
          console.log(`retry  ${browser.name}: ${name}: ${error.message}`);
          continue;
        }
        failures.push(`${browser.name}: ${name}: ${error.message}`);
        console.log(`FAILED ${browser.name}: ${name}: ${error.message}`);
      }
      break;
    }
  }
  return failures;
}

// The shipped tree as a user installs it, which grants no host, with the test's
// additions that let a test page reach the settings page and the driver page.
function optInTree(shipped, scratch) {
  const tree = fs.mkdtempSync(path.join(scratch, 'optin-tree-'));
  copyTree(shipped, tree);
  const manifest = JSON.parse(fs.readFileSync(path.join(shipped, 'manifest.json'), 'utf8'));
  manifest.web_accessible_resources = [{
    resources: ['options.html', 'options.js', 'driver.html', 'driver.js'],
    matches: ['http://localhost/*'],
  }];
  fs.writeFileSync(path.join(tree, 'manifest.json'), JSON.stringify(manifest));
  for (const file of ['driver.html', 'driver.js']) {
    fs.copyFileSync(path.join(__dirname, file), path.join(tree, file));
  }
  return tree;
}

// WebDriver's key codes.
const TAB_KEY = '';
const SPACE_KEY = ' ';

// The opt-in, from the settings page, in Firefox. Firefox shows its prompt for
// an optional permission unless a preference turns it off, so there the user's
// own keystrokes on the settings page's switch can ask for the hosts, and the
// check sees the background register the content script when they are granted,
// run it in the pages already open, and take it back and stop it when they
// are given back. Chromium shows its prompt as a window of its own, which a
// headless test can't answer: it only ever gets the hosts from the test tree.
async function checkOptIn(pageBase, scratch, server) {
  const browser = await startFirefox({
    binary: required('KPA_TEST_FIREFOX'),
    tree: optInTree(required('KPA_TREE_FIREFOX'), scratch),
    profile: path.join(scratch, 'optin-profile'),
    pageBase,
    prefs: ['user_pref("extensions.webextOptionalPermissionPrompts", false);'],
  });
  try {
    assert.equal(await registeredScripts(browser, server, pageBase, 1), null, 'registered before the user said so');

    const open = `${pageBase}/page/login.html`;
    const openTab = await browser.visit(open);
    const settings = await browser.visitExtensionPage(`${browser.extensionUrl}/options.html`);
    await sleep(1500);

    // The first Tab moves the focus to the switch, and Space presses it.
    await settings.press(TAB_KEY, SPACE_KEY);
    assert.deepEqual(await registeredScripts(browser, server, pageBase), ['kpa-watch'], 'registered once granted');
    const opened = await watchedAnswer(browser, server, open);
    assert.equal(opened.present, true, 'the script runs in the page that was open');
    const later = await browser.visit(`${pageBase}/page/login-with-a-code.html`);
    assert.equal((await watchedAnswer(browser, server, `${pageBase}/page/login-with-a-code.html`)).present, true, 'and in the next');
    await later.close();

    await settings.press(SPACE_KEY);
    let registered = ['kpa-watch'];
    for (let i = 0; i < 20 && registered !== null; i++) {
      registered = await registeredScripts(browser, server, pageBase, 1);
    }
    assert.equal(registered, null, 'unregistered once given back');
    const stopped = await drive(browser, server, open, { mode: 'watch', until: 'gone', tab: String(opened.tabId) });
    assert.deepEqual(stopped, { gone: true }, 'and stopped in the page that was open');
    await settings.close();
    await openTab.close();
  } finally {
    await browser.stop();
  }
}

async function main() {
  const scratch = fs.mkdtempSync(path.join(os.tmpdir(), 'kpa-find-'));
  const { server, port, result, asked } = await startServer();
  const pageBase = `http://localhost:${port}`;
  // Each browser is started for this many pages at a time. Firefox's memory
  // grows by about 10 MB a page over a run (a page opens tabs and has scripts
  // evaluated in each), and it is restarted before that adds up.
  const starts = [
    ['chromium', Object.keys(pages).length, (run) => startChromium({
      binary: required('KPA_TEST_CHROMIUM'),
      tree: testTree(required('KPA_TREE_CHROMIUM'), scratch, pageBase),
      profile: path.join(scratch, `chromium-profile-${run}`),
    })],
    ['firefox', 20, (run) => startFirefox({
      binary: required('KPA_TEST_FIREFOX'),
      tree: testTree(required('KPA_TREE_FIREFOX'), scratch, pageBase),
      profile: path.join(scratch, `firefox-profile-${run}`),
      pageBase,
    })],
  ];

  const failures = [];
  for (const [name, perRun, start] of starts) {
    const began = Date.now();
    const names = Object.keys(pages);
    for (let run = 0; run * perRun < names.length; run++) {
      let browser;
      try {
        browser = await start(run);
        browser.pageBase = pageBase;
        await waitForRegistration(browser, { result }, pageBase);
        failures.push(...await runBrowser(browser, { result, asked }, names.slice(run * perRun, (run + 1) * perRun)));
      } catch (error) {
        failures.push(`${name}: ${error.message}`);
        console.log(`FAILED ${name}: ${error.message}`);
      } finally {
        if (browser) {
          await browser.stop();
        }
      }
    }
    console.log(`${name}: ${Math.round((Date.now() - began) / 1000)}s`);
  }
  try {
    await checkOptIn(pageBase, scratch, { result });
    console.log('ok     firefox: the opt-in from the settings page');
  } catch (error) {
    failures.push(`firefox: the opt-in from the settings page: ${error.message}`);
    console.log(`FAILED firefox: the opt-in from the settings page: ${error.message}`);
  }
  server.close();
  fs.rmSync(scratch, { recursive: true, force: true });
  if (failures.length > 0) {
    console.log(`\n${failures.length} failed:\n${failures.join('\n')}`);
    process.exit(1);
  }
  console.log(`\nall ${Object.keys(pages).length} pages pass in both browsers, and the opt-in works in Firefox`);
}

main().catch((error) => {
  console.error(error);
  process.exit(1);
});
