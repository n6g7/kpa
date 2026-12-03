// Runs find.js, as the background injects it, on every test page in headless
// Chromium and Firefox, and checks the fields each outlines.
//
// The browsers and the extension's trees come from the environment:
//   KPA_TEST_CHROMIUM, KPA_TEST_FIREFOX: the browsers' executables;
//   KPA_TREE_CHROMIUM, KPA_TREE_FIREFOX: each browser's extension tree.
//
// A tree is loaded as it ships, plus two things for the test: a host
// permission for the test pages, which stands in for the toolbar click that
// grants a tab's access, and the driver page that injects the scripts. The
// driver page is web-accessible, for the browser that can only reach it
// from a web page.

const assert = require('node:assert/strict');
const { isDeepStrictEqual } = require('node:util');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { startChromium } = require('./chromium');
const { startFirefox } = require('./firefox');
const { pages } = require('./pages');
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

// The shipped tree with the test's additions, in a directory of its own.
function testTree(shipped, scratch) {
  const tree = fs.mkdtempSync(path.join(scratch, 'tree-'));
  copyTree(shipped, tree);
  const manifest = JSON.parse(fs.readFileSync(path.join(shipped, 'manifest.json'), 'utf8'));
  manifest.host_permissions = ['http://localhost/*', 'http://127.0.0.1/*'];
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
    for (const id of expect.typed) {
      assert.deepEqual(
        events.filter((event) => event.startsWith(`${id}:`)),
        TYPING.map((type) => `${id}:${type}`),
        `${id} gets the events of typing, in order`,
      );
    }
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

async function runBrowser(browser, server) {
  const failures = [];
  for (const [name, page] of Object.entries(pages)) {
    const pageUrl = `${browser.pageBase}/page/${name}.html${page.focus ? '#focus' : ''}`;
    const tab = await browser.visit(pageUrl);
    try {
      await withDriver(browser, server, pageUrl, page, async (output) => {
        check(page, output);
        if (page.fill) {
          await checkFill(page.fill.expect, output.filled, tab);
        }
        const { hide, remove } = (page.fill && page.fill.between) || {};
        await checkOutlinesGo(tab, output.before, [hide, remove].filter(Boolean));
      });
      console.log(`ok     ${browser.name}: ${name}`);
    } catch (error) {
      failures.push(`${browser.name}: ${name}: ${error.message}`);
      console.log(`FAILED ${browser.name}: ${name}: ${error.message}`);
    } finally {
      await tab.close();
    }
  }
  return failures;
}

async function main() {
  const scratch = fs.mkdtempSync(path.join(os.tmpdir(), 'kpa-find-'));
  const { server, port, result } = await startServer();
  const pageBase = `http://localhost:${port}`;
  const starts = [
    ['chromium', () => startChromium({
      binary: required('KPA_TEST_CHROMIUM'),
      tree: testTree(required('KPA_TREE_CHROMIUM'), scratch),
      profile: path.join(scratch, 'chromium-profile'),
    })],
    ['firefox', () => startFirefox({
      binary: required('KPA_TEST_FIREFOX'),
      tree: testTree(required('KPA_TREE_FIREFOX'), scratch),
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
      failures.push(...await runBrowser(browser, { result }));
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
  server.close();
  fs.rmSync(scratch, { recursive: true, force: true });
  if (failures.length > 0) {
    console.log(`\n${failures.length} failed:\n${failures.join('\n')}`);
    process.exit(1);
  }
  console.log(`\nall ${Object.keys(pages).length} pages pass in both browsers`);
}

main().catch((error) => {
  console.error(error);
  process.exit(1);
});
