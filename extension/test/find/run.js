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
//
// The test tree has passkeys turned on, and its background answers a sign-in
// itself (fake-kpa.js): pages that ask for a passkey are given the credential
// the page script makes of its answer, in each browser, and the check reads
// what reached kpa and what became of a request the page or the tab ended. A
// page that waits for a passkey (a conditional `get`) has the browser's own
// request at once, which a witness (../witness.js) counts, and is asked of kpa
// once its tab is in front. The opt-in from the settings page, in Firefox, runs
// with the badge's switch and passkeys' in each order.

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

// The code that answers a passkey sign-in in place of kpa and turns passkeys
// on, which stands in for the click on the settings page's switch, as the
// granted hosts stand in for the permission it asks for. The witness
// (../witness.js), which counts the calls of the browser's own `get`, is
// registered first, where passkeys' page script will be, so that the page
// script keeps it as the browser's `get`.
const fakeKpa = (base) => `${fs.readFileSync(path.join(__dirname, 'fake-kpa.js'), 'utf8').replace('__BASE__', base)}
chrome.scripting.registerContentScripts([{
  id: 'a-witness',
  js: ['witness.js'],
  world: 'MAIN',
  matches: ['https://*/*', 'http://localhost/*', 'http://*.localhost/*'],
  allFrames: true,
  runAt: 'document_start',
}]).catch(() => {});
chrome.storage.local.set({ passkeys: true });
`;

// The code put after the test tree's background: the driver page asks for the
// background's own `writeValues`, as `fillLogin` calls it once kpa has
// answered, with the values it names.
const writeHook = `
chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (message && message.type === '__write') {
    writeValues(message.tabId, message.origin, message.documentId, message.values).then(sendResponse);
    return true;
  }
  return false;
});
`;

// The shipped tree with the test's additions, in a directory of its own.
function testTree(shipped, scratch, pageBase) {
  const tree = fs.mkdtempSync(path.join(scratch, 'tree-'));
  copyTree(shipped, tree);
  const background = path.join(tree, 'background.js');
  fs.writeFileSync(background, countAsks(pageBase) + fakeKpa(pageBase) + fs.readFileSync(background, 'utf8') + writeHook);
  const manifest = JSON.parse(fs.readFileSync(path.join(shipped, 'manifest.json'), 'utf8'));
  manifest.host_permissions = manifest.optional_host_permissions;
  delete manifest.optional_host_permissions;
  manifest.web_accessible_resources = [{ resources: ['driver.html', 'driver.js'], matches: ['http://localhost/*'] }];
  fs.writeFileSync(path.join(tree, 'manifest.json'), JSON.stringify(manifest));
  for (const file of ['driver.html', 'driver.js']) {
    fs.copyFileSync(path.join(__dirname, file), path.join(tree, file));
  }
  fs.copyFileSync(path.join(__dirname, '..', 'witness.js'), path.join(tree, 'witness.js'));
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
async function registeredScripts(browser, server, pageBase, seconds = 10, ids = undefined) {
  const output = await drive(browser, server, `${pageBase}/page/registered`, {
    mode: 'registered',
    wait: String(seconds),
    ...(ids !== undefined && { ids: ids.join(',') }),
  });
  return output.error === undefined ? output.registered : null;
}

// The scripts the background registers for each feature.
const WATCH_IDS = ['kpa-watch'];
const PASSKEY_IDS = ['kpa-passkey-page', 'kpa-passkey-relay'];

// Waits until the background has registered exactly the content scripts with
// these ids, so that the pages opened next get them, or says what it had when
// it gave up.
async function waitForScripts(browser, server, pageBase, ids, seconds = 10) {
  const found = await registeredScripts(browser, server, pageBase, seconds, ids);
  assert.deepEqual(found, [...ids].sort(), 'the content scripts registered');
}

// Waits until the background has registered the badge's content script and
// passkeys', so that the pages opened next get them.
async function waitForRegistration(browser, server, pageBase) {
  await waitForScripts(browser, server, pageBase, [...PASSKEY_IDS, ...WATCH_IDS]);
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
  const documents = [document];
  for (const doc of documents) {
    documents.push(...[...doc.querySelectorAll('iframe')].map((frame) => frame.contentDocument));
  }
  const inputs = documents.flatMap((doc) => [...doc.querySelectorAll('input')]);
  return {
    inputs: Object.fromEntries(inputs.map((input) => [input.id, input.value])),
    model: page.__model,
    log: page.__log,
    active: document.activeElement.id || document.activeElement.tagName,
  };
})())`;

const TYPING = ['focus', 'input', 'change', 'blur'];

// What fill.js wrote, which kinds it left alone, and what the page saw.
async function checkFill(browser, expect, filled, tab) {
  if (expect.background) {
    // The background's write for a tab that moved: the answer tells the popup
    // to list again, and the page that replaced the document was sent nothing.
    assert.deepEqual(
      filled.control.got,
      [{ origin: 'control', values: { username: 'alice', password: 'hunter2' } }],
      'the stand-in records what it is called with',
    );
    assert.deepEqual(filled.answer, { v: 3, ok: false, error: 'origin_changed' }, 'the answer');
    assert.equal(filled.seen.origin, `http://127.0.0.1:${new URL(browser.pageBase).port}`, 'the page that replaced the document');
    assert.deepEqual(filled.seen.got, [], 'what the page that replaced the document was sent');
  } else if (expect.moved) {
    // Firefox refuses an injection pinned to the document the page replaced.
    // Chromium delivers it to the document that replaced it, where nothing is
    // written: the fields it looks for were found in another one. It never
    // lands in the old document.
    if (filled.refused === undefined) {
      assert.ok(filled.landed !== undefined, 'the injection says where it landed');
      assert.notEqual(filled.landed, filled.listed, 'the injection landed in the document that replaced the listed one');
      assert.deepEqual(filled.written, [], 'written');
    }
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
        await checkFill(browser, page.fill.expect, output.filled, tab);
      }
      const { hide, remove } = (page.fill && page.fill.between) || {};
      await checkOutlinesGo(tab, output.before, [hide, remove].filter(Boolean));
    });
  } finally {
    await tab.close();
  }
}

// The page the passkey checks open, with what it is to do and the key it
// reports under.
const passkeyUrl = (pageBase, action, key) => `${pageBase}/passkey/page?do=${action}&key=${key}`;

async function pollFor(what, condition, seconds = 10) {
  for (let i = 0; i < seconds * 10; i++) {
    if (condition()) {
      return;
    }
    await sleep(100);
  }
  assert.fail(`never ${what}`);
}

// What a page reports of a credential it was given: the one a browser gives,
// made of the answer of the test's kpa, which carries the request in the user
// handle, for the origin the browser gives the extension.
function assertCredential(got, origin) {
  assert.equal(got.error, undefined, got.error);
  assert.equal(got.first, true, 'the page\'s first script finds `get` replaced already');
  assert.equal(got.isCredential, true, 'a PublicKeyCredential');
  assert.equal(got.isResponse, true, 'an AuthenticatorAssertionResponse');
  assert.equal(got.tag, '[object PublicKeyCredential]');
  assert.equal(got.responseTag, '[object AuthenticatorAssertionResponse]');
  assert.equal(got.id, 'dGhlIGNyZWRlbnRpYWw');
  assert.equal(got.type, 'public-key');
  assert.equal(got.attachment, 'platform');
  assert.equal(got.rawIdIsBuffer, true, 'rawId is an ArrayBuffer');
  assert.equal(got.rawId, 'the credential');
  assert.deepEqual(got.clientData, { type: 'webauthn.get', challenge: 'AQID', origin, crossOrigin: false });
  assert.equal(got.authenticatorDataLength, 37);
  assert.equal(got.signature, 'the signature');
  assert.deepEqual(got.extensions, {});
  assert.deepEqual(got.ownKeys, []);
  assert.equal(got.same, true, 'rawId is one object');
  assert.deepEqual(got.json, {
    id: got.id,
    rawId: got.id,
    response: {
      clientDataJSON: got.json.response.clientDataJSON,
      authenticatorData: got.json.response.authenticatorData,
      signature: got.json.response.signature,
      userHandle: got.json.response.userHandle,
    },
    authenticatorAttachment: 'platform',
    clientExtensionResults: {},
    type: 'public-key',
  });
}

// A page that asks for a passkey is given the credential a browser would give,
// made from kpa's answer; the page script was there before the page's first
// script; and the request kpa got is the one the page made, for the origin the
// browser gives the extension.
async function checkPasskeyObject(browser, server) {
  const before = server.passkeyRequests.length;
  const tab = await browser.visit(passkeyUrl(browser.pageBase, 'object', 'object'));
  try {
    const got = await server.result('object');
    const origin = new URL(browser.pageBase).origin;
    assertCredential(got, origin);
    // What kpa was asked: the origin from the browser, the site's id as the
    // page wrote it, and the page's challenge and ids as base64url.
    const request = {
      v: 3,
      op: 'passkey_sign_in',
      origin,
      top_origin: origin,
      site: new URL(origin).hostname,
      allow: ['Bwg'],
      challenge: 'AQID',
    };
    assert.deepEqual(got.userHandle, request, 'the request in the answer');
    assert.deepEqual(server.passkeyRequests.slice(before), [request], 'the request the background sent');
  } finally {
    await tab.close();
  }
}

// A frame of the page's own origin is served, with its own origin and the
// tab's; a frame of another origin, and a frame of the page's own inside it, are
// left to the browser, whatever the browser then does: kpa is not asked.
async function checkPasskeyFrames(browser, server) {
  const before = server.passkeyRequests.length;
  const tab = await browser.visit(passkeyUrl(browser.pageBase, 'frames', 'frames'));
  try {
    const same = await server.result('frame-same');
    const origin = new URL(browser.pageBase).origin;
    assert.equal(same.error, undefined, same.error);
    assert.equal(same.userHandle.origin, origin);
    assert.equal(same.userHandle.top_origin, origin);
    for (const key of ['frame-other', 'frame-nested-inner']) {
      const left = await server.result(key);
      assert.equal(left.first, true, `${key}: the page script was there`);
      assert.ok(left.pending || left.error, `${key}: ${JSON.stringify(left)}`);
      assert.equal(left.userHandle, undefined, `${key} was given an assertion from kpa`);
    }
    assert.deepEqual(
      server.passkeyRequests.slice(before).map((request) => request.origin),
      [origin],
      'only the frame of the page\'s own origin reached kpa',
    );
  } finally {
    await tab.close();
  }
}

// The page ending its request ends it with kpa: the connection the background
// holds for it closes.
async function checkPasskeyAbort(browser, server) {
  const ended = server.passkeysEnded();
  const tab = await browser.visit(passkeyUrl(browser.pageBase, 'abort', 'abort'));
  try {
    assert.deepEqual(await server.result('abort'), { error: 'AbortError' });
    await pollFor('ended with kpa', () => server.passkeysEnded() > ended);
    assert.equal(server.passkeysEnded(), ended + 1);
  } finally {
    await tab.close();
  }
}

// A closed tab ends the request with kpa too.
async function checkPasskeyTabClosed(browser, server) {
  const ended = server.passkeysEnded();
  const asked = server.passkeyRequests.length;
  const tab = await browser.visit(passkeyUrl(browser.pageBase, 'hold', 'hold'));
  await pollFor('asked kpa', () => server.passkeyRequests.length > asked);
  assert.equal(server.passkeysEnded(), ended, 'a request nobody ended is still waiting');
  await tab.close();
  await pollFor('ended with kpa', () => server.passkeysEnded() > ended);
}

// A document the browser's own `get` would refuse is not served either: one
// whose own origin is opaque, as a sandboxed document's is whatever its URL says,
// and one whose permissions policy turns passkeys off, where the browser has
// that policy (Chromium does, and Firefox neither exposes it nor refuses its own
// `get` for it, so a page of Firefox that sets it is served). kpa is asked
// nothing for a document refused: the request is the browser's, which says what
// it thinks.
async function checkPasskeyRefusedDocuments(browser, server) {
  for (const [name, refused] of [['sandboxed', true], ['no-policy', browser.name === 'chromium']]) {
    const before = server.passkeyRequests.length;
    const tab = await browser.visit(`${browser.pageBase}/passkey/${name}?do=frame&key=${name}`);
    try {
      const got = await server.result(name);
      assert.equal(got.first, true, `${name}: the page script was there`);
      if (refused) {
        assert.ok(got.pending || got.error, `${name}: ${JSON.stringify(got)}`);
        assert.equal(got.userHandle, undefined, `${name}: given an assertion from kpa`);
        assert.equal(server.passkeyRequests.length, before, `${name}: kpa was asked`);
      } else {
        assert.equal(got.isCredential, true, `${name}: served`);
        assert.equal(server.passkeyRequests.length, before + 1, `${name}: kpa was asked once`);
      }
    } finally {
      await tab.close();
    }
  }
}

// One request of a tab at a time: a frame of the page that asks while the page's
// own request waits is answered `busy` at once, and is the browser's. Only the
// first reaches kpa.
async function checkPasskeyBusy(browser, server) {
  const before = server.passkeyRequests.length;
  const ended = server.passkeysEnded();
  const tab = await browser.visit(passkeyUrl(browser.pageBase, 'busy', 'busy'));
  try {
    await pollFor('asked kpa', () => server.passkeyRequests.length > before);
    const left = await server.result('frame-busy');
    assert.equal(left.first, true, 'the page script was there');
    assert.ok(left.pending || left.error, JSON.stringify(left));
    assert.equal(left.userHandle, undefined, 'given an assertion from kpa');
    assert.deepEqual(server.passkeyRequests.slice(before).map((request) => request.site), ['hold']);
  } finally {
    await tab.close();
  }
  await pollFor('ended with kpa', () => server.passkeysEnded() > ended);
}

// The page's own timeout, at the shortest a browser keeps, ends the request with
// a NotAllowedError, and with kpa.
async function checkPasskeyTimeout(browser, server) {
  const ended = server.passkeysEnded();
  const tab = await browser.visit(passkeyUrl(browser.pageBase, 'timeout', 'timeout'));
  try {
    const got = await server.result('timeout', 40);
    assert.equal(got.error, 'NotAllowedError');
    assert.ok(got.seconds >= 9 && got.seconds <= 20, `after ${got.seconds} seconds`);
    await pollFor('ended with kpa', () => server.passkeysEnded() > ended);
  } finally {
    await tab.close();
  }
}

// A page that is navigated away from, to a page of its own origin and to one of
// another, ends its request with kpa, and the tab's next page can ask. A page
// the browser keeps for its Back button isn't gone, and has to end its request
// all the same.
async function checkPasskeyNavigated(browser, server) {
  const origin = new URL(browser.pageBase).origin;
  const other = origin.replace('localhost', 'other.localhost');
  for (const [name, next] of [['same', origin], ['cross', other]]) {
    const before = server.passkeyRequests.length;
    const ended = server.passkeysEnded();
    const tab = await browser.visit(passkeyUrl(browser.pageBase, 'hold', `held-${name}`));
    try {
      await pollFor('asked kpa', () => server.passkeyRequests.length > before);
      await tab.evaluate(`void (location.href = ${JSON.stringify(passkeyUrl(next, 'object', `after-${name}`))})`);
      await pollFor('ended with kpa', () => server.passkeysEnded() > ended);
      const got = await server.result(`after-${name}`);
      assert.equal(got.error, undefined, `${name}: ${got.error}`);
      assert.equal(got.userHandle.origin, next, `${name}: the next page's request reached kpa`);
    } finally {
      await tab.close();
    }
  }
}

// The page's tab, in front and with the focus: a page that waits for a passkey
// is asked of kpa once it is, as the user looking at it.
async function inFront(tab) {
  await tab.focus();
  await sleep(300);
}

// Asks the page to say what became of its requests, once the test has given
// them time, and reads it.
async function pageReports(tab, server, key) {
  await tab.evaluate('void (window.wrappedJSObject || window).__report()');
  return server.result(key);
}

// A page that waits for a passkey, with its tab in front, has the browser's own
// request as it asked, made once and at once, and kpa is asked the same: as a
// page that waits, for the origin the browser gives the extension. kpa's answer
// settles the page's promise with the credential a browser would give, and ends
// the browser's request through the signal the page script put in its options.
async function checkPasskeyWaiting(browser, server) {
  const before = server.passkeyRequests.length;
  const tab = await browser.visit(passkeyUrl(browser.pageBase, 'waiting', 'waiting'));
  try {
    await inFront(tab);
    const got = await server.result('waiting');
    const origin = new URL(browser.pageBase).origin;
    assertCredential(got, origin);
    const request = {
      v: 3,
      op: 'passkey_sign_in',
      origin,
      top_origin: origin,
      site: new URL(origin).hostname,
      allow: ['Bwg'],
      challenge: 'AQID',
      waiting: true,
    };
    assert.deepEqual(got.userHandle, request, 'the request in the answer');
    assert.deepEqual(server.passkeyRequests.slice(before), [request], 'the request the background sent');
    assert.equal(got.nativeGets, 1, 'the browser\'s own request was made once');
    assert.deepEqual(got.nativeSignalsAborted, [true], 'and ended when kpa signed the page in');
  } finally {
    await tab.close();
  }
}

// A page that loads in a tab behind the others has the browser's request at
// once, and kpa hears nothing until the tab comes to the front, and then it is
// asked once.
async function checkPasskeyWaitingHeld(browser, server) {
  const before = server.passkeyRequests.length;
  const tab = await browser.visit(passkeyUrl(browser.pageBase, 'waiting', 'held-waiting'), { background: true });
  try {
    await sleep(2500);
    assert.equal(server.passkeyRequests.length, before, 'kpa heard of a tab that is not in front');
    await inFront(tab);
    const got = await server.result('held-waiting');
    assert.equal(got.error, undefined, got.error);
    assert.equal(got.nativeGets, 1);
    assert.deepEqual(
      server.passkeyRequests.slice(before).map((request) => [request.waiting, request.site]),
      [[true, new URL(browser.pageBase).hostname]],
      'asked once, as a page that waits',
    );
  } finally {
    await tab.close();
  }
}

// A request that waits is held on what the relay reads, not on what the page
// says of itself: a page that claims in every way it can to be visible and
// focused, and sends the events a browser sends, in a tab behind the others, has
// its request that waits sent to kpa only once the tab is in front. (The page's
// own script can ask the button's way from a hidden tab: `autofill` is a
// convenience, not a boundary.)
async function checkPasskeyWaitingHostile(browser, server) {
  const before = server.passkeyRequests.length;
  const tab = await browser.visit(passkeyUrl(browser.pageBase, 'waiting-hostile', 'hostile'), { background: true });
  try {
    await sleep(3000);
    assert.equal(server.passkeyRequests.length, before, 'kpa heard of a tab that is not in front');
    await inFront(tab);
    const got = await server.result('hostile');
    assert.equal(got.error, undefined, got.error);
    assert.equal(server.passkeyRequests.length, before + 1, 'asked when it came to the front');
  } finally {
    await tab.close();
  }
}

// kpa's answers other than a sign-in are not the page's to see: a request kpa
// refuses leaves the page's promise pending, with the browser's request up and
// not a single event from the relay for the page to hear.
async function checkPasskeyWaitingRefused(browser, server) {
  const before = server.passkeyRequests.length;
  const tab = await browser.visit(passkeyUrl(browser.pageBase, 'waiting-denied', 'denied'));
  try {
    await inFront(tab);
    await pollFor('asked kpa', () => server.passkeyRequests.length > before);
    await sleep(2000);
    const got = await pageReports(tab, server, 'denied');
    assert.deepEqual(got, { asks: 1, settled: false, heard: 0, nativeGets: 1, nativeSignalsAborted: [false] });
    assert.equal(server.passkeyRequests.length, before + 1);
  } finally {
    await tab.close();
  }
}

// A document sends kpa one request that waits: a page that ends its request and
// asks again, after kpa has been asked, is not asked of kpa again, and the
// browser has the new request as it has the first.
async function checkPasskeyWaitingOnce(browser, server) {
  const before = server.passkeyRequests.length;
  const tab = await browser.visit(passkeyUrl(browser.pageBase, 'waiting-denied', 'twice'));
  try {
    await inFront(tab);
    await pollFor('asked kpa', () => server.passkeyRequests.length > before);
    await tab.evaluate('void (window.wrappedJSObject || window).__again()');
    await sleep(2000);
    const got = await pageReports(tab, server, 'twice');
    assert.deepEqual(got, { asks: 2, settled: false, heard: 0, nativeGets: 2, nativeSignalsAborted: [true, false] });
    assert.equal(server.passkeyRequests.length, before + 1, 'kpa was asked once');
  } finally {
    await tab.close();
  }
}

// A page that makes a second request that waits without ending the first is
// answered for the one the browser keeps, whichever it is: Firefox aborts the
// first, Chromium refuses the second. kpa is offered that one, once, and signs
// it in; the other has the browser's error.
async function checkPasskeyWaitingTwice(browser, server) {
  const before = server.passkeyRequests.length;
  const tab = await browser.visit(passkeyUrl(browser.pageBase, 'waiting-both', 'both'));
  try {
    await inFront(tab);
    await pollFor('asked kpa', () => server.passkeyRequests.length > before);
    await sleep(1500);
    const got = await pageReports(tab, server, 'both');
    const [live, ended] = browser.name === 'firefox' ? ['second', 'first'] : ['first', 'second'];
    const credential = (name) => [Buffer.from(name).toString('base64url')];
    assert.deepEqual(got.outcomes[live], { signed: credential(live) }, `the ${live} is signed in`);
    assert.deepEqual(
      got.outcomes[ended],
      { error: browser.name === 'firefox' ? 'AbortError' : 'OperationError' },
      `the ${ended} has the browser's error`,
    );
    assert.deepEqual(
      server.passkeyRequests.slice(before).map((request) => [request.allow, request.waiting]),
      [[credential(live), true]],
      'kpa was offered the live request, once',
    );
  } finally {
    await tab.close();
  }
}

// The page ending its request that waits ends it with kpa, and the browser's.
async function checkPasskeyWaitingAbort(browser, server) {
  const before = server.passkeyRequests.length;
  const ended = server.passkeysEnded();
  const tab = await browser.visit(passkeyUrl(browser.pageBase, 'waiting-abort', 'waiting-abort'));
  try {
    await inFront(tab);
    await pollFor('asked kpa', () => server.passkeyRequests.length > before);
    assert.equal(server.passkeysEnded(), ended, 'a request nobody ended is still waiting');
    await tab.evaluate('void (window.wrappedJSObject || window).__abort()');
    assert.deepEqual(await server.result('waiting-abort'), {
      error: 'AbortError',
      nativeGets: 1,
      nativeSignalsAborted: [true],
    });
    await pollFor('ended with kpa', () => server.passkeysEnded() > ended);
  } finally {
    await tab.close();
  }
}

// A request of the page's button takes the place of the request that waits when
// kpa has it: that one is ended with kpa, and the button's is answered.
async function checkPasskeyWaitingButton(browser, server) {
  const before = server.passkeyRequests.length;
  const ended = server.passkeysEnded();
  const tab = await browser.visit(passkeyUrl(browser.pageBase, 'waiting-button', 'waiting-button'));
  try {
    await inFront(tab);
    await pollFor('asked kpa', () => server.passkeyRequests.length > before);
    await tab.evaluate('void (window.wrappedJSObject || window).__button()');
    const got = await server.result('waiting-button');
    assert.equal(got.error, undefined, got.error);
    await pollFor('ended with kpa', () => server.passkeysEnded() > ended);
    assert.equal(server.passkeysEnded(), ended + 1);
    assert.deepEqual(
      server.passkeyRequests.slice(before).map((request) => [request.allow, request.waiting]),
      [[[Buffer.from('hold').toString('base64url')], true], [['Bwg'], undefined]],
    );
    assert.equal(got.nativeGets, 1, 'the browser has only the request that waits');
    assert.deepEqual(got.nativeSignalsAborted, [false]);
  } finally {
    await tab.close();
  }
}

// The documents the relay refuses are not asked of kpa for a page that waits
// either: the request is the browser's, which has it as it asked.
async function checkPasskeyWaitingRefusedDocuments(browser, server) {
  for (const [name, refused] of [['sandboxed', true], ['no-policy', browser.name === 'chromium']]) {
    const before = server.passkeyRequests.length;
    const tab = await browser.visit(`${browser.pageBase}/passkey/${name}?do=waiting-frame&key=waiting-${name}`);
    try {
      await inFront(tab);
      const got = await server.result(`waiting-${name}`);
      assert.equal(got.first, true, `${name}: the page script was there`);
      if (refused) {
        assert.ok(got.pending || got.error, `${name}: ${JSON.stringify(got)}`);
        assert.equal(got.userHandle, undefined, `${name}: given an assertion from kpa`);
        assert.equal(server.passkeyRequests.length, before, `${name}: kpa was asked`);
      } else {
        assert.equal(got.isCredential, true, `${name}: served`);
        assert.equal(server.passkeyRequests.length, before + 1, `${name}: kpa was asked once`);
      }
    } finally {
      await tab.close();
    }
  }
}

async function checkPasskeys(browser, server, pageBase) {
  const failures = [];
  await waitForScripts(browser, server, pageBase, [...PASSKEY_IDS, ...WATCH_IDS]);
  for (const [name, check] of [
    ['a credential made of kpa\'s answer', checkPasskeyObject],
    ['frames of the page\'s origin and of others', checkPasskeyFrames],
    ['an abort ends the request with kpa', checkPasskeyAbort],
    ['a closed tab ends the request with kpa', checkPasskeyTabClosed],
    ['a sandboxed document and one whose policy turns passkeys off are left to the browser', checkPasskeyRefusedDocuments],
    ['a frame asking while the tab\'s request waits is the browser\'s', checkPasskeyBusy],
    ['the page\'s timeout ends the request with kpa', checkPasskeyTimeout],
    ['a page navigated away from ends its request with kpa, and the tab can ask again', checkPasskeyNavigated],
    ['a page that waits has the browser\'s request, and kpa signs it in', checkPasskeyWaiting],
    ['a page that waits in a tab behind the others is asked of kpa once the tab is in front', checkPasskeyWaitingHeld],
    ['a request that waits is held for a tab behind the others, whatever the page claims', checkPasskeyWaitingHostile],
    ['a page that waits is told nothing of kpa\'s refusal', checkPasskeyWaitingRefused],
    ['a document asks kpa once for a page that waits', checkPasskeyWaitingOnce],
    ['a page ending its request that waits ends it with kpa and the browser', checkPasskeyWaitingAbort],
    ['a second request that waits, made without ending the first, is answered for the one the browser keeps', checkPasskeyWaitingTwice],
    ['a request of the page\'s button takes the place of one that waits', checkPasskeyWaitingButton],
    ['a sandboxed document and one whose policy turns passkeys off are left to the browser for a page that waits', checkPasskeyWaitingRefusedDocuments],
  ]) {
    try {
      await check(browser, server);
      console.log(`ok     ${browser.name}: passkeys: ${name}`);
    } catch (error) {
      failures.push(`${browser.name}: passkeys: ${name}: ${error.message}`);
      console.log(`FAILED ${browser.name}: passkeys: ${name}: ${error.message}`);
    }
  }
  return failures;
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
const TAB_KEY = '\uE004';
const SHIFT_KEY = '\uE008';
const SPACE_KEY = ' ';

// The opt-in, from the settings page, in Firefox. Firefox shows its prompt for
// an optional permission unless a preference turns it off, so there the user's
// own keystrokes on the settings page's switches can ask for the hosts, and the
// check sees the background register what each switch turns on when the hosts
// are granted, and take it back and stop it when they are given back: the
// badge's content script, run in the pages already open, and passkeys' page
// script and relay, which only the pages loaded next get. The switches go on
// and off in both orders, and the hosts go back only once both are off.
// Chromium shows its prompt as a window of its own, which a headless test can't
// answer: it only ever gets the hosts from the test tree.
async function checkOptIn(pageBase, scratch, server) {
  const browser = await startFirefox({
    binary: required('KPA_TEST_FIREFOX'),
    tree: optInTree(required('KPA_TREE_FIREFOX'), scratch),
    profile: path.join(scratch, 'optin-profile'),
    pageBase,
    prefs: ['user_pref("extensions.webextOptionalPermissionPrompts", false);'],
  });
  try {
    const registered = (ids, what) => waitForScripts(browser, server, pageBase, ids, 10).then(() => {}, (error) => {
      throw new Error(`${what}: ${error.message}`);
    });
    // Nothing is registered before the user says so.
    assert.deepEqual(await registeredScripts(browser, server, pageBase, 1, []), [], 'registered before the user said so');

    const open = `${pageBase}/page/login.html`;
    const openTab = await browser.visit(open);
    const replacedUrl = passkeyUrl(pageBase, 'replaced', 'replaced');
    const passkeyTab = await browser.visit(replacedUrl);
    const settings = await browser.visitExtensionPage(`${browser.extensionUrl}/options.html`);
    await sleep(1500);
    // Whether the page script has replaced `get` in the page.
    const replaced = async (tab) => tab.evaluate('(window.wrappedJSObject || window).__isReplaced()');
    assert.equal(await replaced(passkeyTab), false, 'replaced before the user said so');

    // The badge first. The first Tab moves the focus to its switch, and Space
    // presses it.
    await settings.press(TAB_KEY, SPACE_KEY);
    await registered(WATCH_IDS, 'the badge\'s script registered once granted, and no passkeys\'');
    const opened = await watchedAnswer(browser, server, open);
    assert.equal(opened.present, true, 'the script runs in the page that was open');
    const later = await browser.visit(`${pageBase}/page/login-with-a-code.html`);
    assert.equal((await watchedAnswer(browser, server, `${pageBase}/page/login-with-a-code.html`)).present, true, 'and in the next');
    await later.close();

    // Then passkeys, with the hosts held already.
    await settings.press(TAB_KEY, SPACE_KEY);
    await registered([...PASSKEY_IDS, ...WATCH_IDS], 'passkeys\' scripts registered beside the badge\'s');
    assert.equal(await replaced(passkeyTab), false, 'the page that was open has no page script until it loads again');
    const loaded = await browser.visit(replacedUrl);
    assert.equal(await replaced(loaded), true, 'the page loaded next has it');
    await loaded.close();

    // Passkeys off, the badge on: the hosts stay.
    await settings.press(SPACE_KEY);
    await registered(WATCH_IDS, 'passkeys\' scripts unregistered, the badge\'s kept');
    assert.equal((await watchedAnswer(browser, server, open)).present, true, 'the badge still runs');

    // The badge off with both off: the hosts go back.
    await settings.press([SHIFT_KEY, TAB_KEY], SPACE_KEY);
    await registered([], 'unregistered once given back');
    const stopped = await drive(browser, server, open, { mode: 'watch', until: 'gone', tab: String(opened.tabId) });
    assert.deepEqual(stopped, { gone: true }, 'and stopped in the page that was open');

    // Passkeys alone: no badge.
    await settings.press(TAB_KEY, SPACE_KEY);
    await registered(PASSKEY_IDS, 'passkeys\' scripts alone');
    const alone = await browser.visit(replacedUrl);
    assert.equal(await replaced(alone), true, 'the page loaded next has the page script');
    await alone.close();

    // The badge too, then off again: passkeys' stay.
    await settings.press([SHIFT_KEY, TAB_KEY], SPACE_KEY);
    await registered([...PASSKEY_IDS, ...WATCH_IDS], 'both');
    await settings.press(SPACE_KEY);
    await registered(PASSKEY_IDS, 'the badge\'s script unregistered, passkeys\' kept');

    // Passkeys off last: the hosts go back.
    await settings.press(TAB_KEY, SPACE_KEY);
    await registered([], 'unregistered once both are off');
    await settings.close();
    await passkeyTab.close();
    await openTab.close();
  } finally {
    await browser.stop();
  }
}

async function main() {
  const scratch = fs.mkdtempSync(path.join(os.tmpdir(), 'kpa-find-'));
  const served = await startServer();
  const { server, port, result } = served;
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
        await waitForRegistration(browser, served, pageBase);
        failures.push(...await runBrowser(browser, served, names.slice(run * perRun, (run + 1) * perRun)));
        if (run === 0) {
          failures.push(...await checkPasskeys(browser, served, pageBase));
        }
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
    console.log('ok     firefox: the opt-in from the settings page, with both switches in each order');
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
