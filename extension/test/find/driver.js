// Part of the test extension only: a page of it that injects the shipped
// find script into the tab showing a test page, as the background does once
// kpa has matched a login, and reports what it did to the test. The outlines
// are left on the page: the test takes the focus back to the page, as closing
// the popup does, and checks they go. The tab's access comes from the test
// manifest's host permission, standing in for the toolbar click, and for the
// user allowing the extension to look at every page in its settings.
//
// The test page's URL is the `url` parameter. With `mode=watch` the page asks
// the content script of the tab showing it whether it has a login form, which
// the browser injected on its own, and reports the answer: the first it gives,
// or, with `until=true` or `until=false`, the first that is that one, or, with
// `until=gone`, that there is no content script to answer any more (the tab is
// then named by `tab`, its id, which every answer carries). With
// `mode=registered` it waits for the background to have registered the content
// script, for `wait` seconds (10 by default), and reports that; with `ids`, a
// comma-separated list that may be empty, the content scripts of exactly those
// ids.

const OUTLINE = ['outline-width', 'outline-style', 'outline-color', 'outline-offset'];

// Injected: the inline style of every element of the page that has an id.
function inlineStyles() {
  return Object.fromEntries([...document.querySelectorAll('[id]')].map((e) => [e.id, e.style.cssText]));
}

// Injected: the fields find.js outlined, and how.
function outlined(properties) {
  return globalThis.kpaOutlines.entries.map(({ element, kind }) => ({
    kind,
    id: element.id,
    priorities: properties.map((property) => element.style.getPropertyPriority(property)),
    offset: element.style.getPropertyValue('outline-offset'),
    // The halo: whether the field shows a shadow, and whether it turns on.
    shadow: element.ownerDocument.defaultView.getComputedStyle(element).boxShadow !== 'none',
    turns: element.getAnimations().some((animation) => animation.effect.getTiming().iterations === Infinity),
  }));
}

// The injection's result, with the document it landed in, when the browser
// says.
async function injectInto(tabId, details, documentId) {
  const target = documentId ? { tabId, documentIds: [documentId] } : { tabId };
  const [injection] = await chrome.scripting.executeScript({ target, ...details });
  return injection;
}

async function inject(tabId, details, documentId) {
  return (await injectInto(tabId, details, documentId)).result;
}

// Injected: makes the extension's world report that the user asked for less
// motion, as the browser would if they had.
function preferReducedMotion() {
  const matchMedia = window.matchMedia.bind(window);
  window.matchMedia = (query) => (query.includes('prefers-reduced-motion')
    ? { matches: true, media: query }
    : matchMedia(query));
}

// Injected: what happens to the page between finding the fields and filling
// them: a field hidden or removed, or the outlines taken off.
function happen({ hide, remove, restoreOutlines, navigate }) {
  if (navigate) {
    location.href = navigate;
  }
  if (hide) {
    document.getElementById(hide).style.display = 'none';
  }
  if (remove) {
    document.getElementById(remove).remove();
  }
  if (restoreOutlines) {
    globalThis.kpaOutlines.restore();
  }
}

// The tab showing the test page. A browser can take a moment to let the
// extension see a tab it has just opened.
async function tabShowing(url) {
  for (let i = 0; i < 50; i++) {
    const tab = (await chrome.tabs.query({})).find((candidate) => candidate.url === url);
    if (tab) {
      return tab;
    }
    await new Promise((resolve) => setTimeout(resolve, 100));
  }
  throw new Error(`no tab shows ${url}`);
}

// Waits until the tab shows a loaded page of `origin`.
async function waitForPageAt(tabId, origin) {
  for (let i = 0; i < 100; i++) {
    try {
      const [injection] = await chrome.scripting.executeScript({
        target: { tabId },
        func: () => `${location.origin} ${document.readyState}`,
      });
      if (injection.result === `${origin} complete`) {
        return;
      }
    } catch (e) {
      // The page is between documents.
    }
    await new Promise((resolve) => setTimeout(resolve, 100));
  }
  throw new Error(`the tab never showed ${origin}`);
}

// The other origin the test sends the tab to: the same server, as another host.
function otherOrigin(pageUrl) {
  const url = new URL(pageUrl);
  url.hostname = '127.0.0.1';
  return url.origin;
}

// Moves the tab to the other origin, as `between` says, and waits for it.
async function moveTab(tabId, pageUrl, between) {
  const navigate = between.navigate && `${otherOrigin(pageUrl)}${new URL(pageUrl).pathname}`;
  await inject(tabId, { func: happen, args: [{ ...between, navigate }] });
  if (navigate) {
    await waitForPageAt(tabId, otherOrigin(pageUrl));
  }
}

// What the page is filled with, as the background does with kpa's answer:
// fill.js is injected, then called with the origin kpa matched, the page's
// own unless the test says otherwise, and the values, both into the document
// the fields were found in. Where that document has been replaced, Firefox
// refuses the injection, and Chromium delivers it to the document that
// replaced it: the result says which document the values reached.
async function fillPage(tabId, pageUrl, documentId, { values, origin, between }) {
  if (between) {
    await moveTab(tabId, pageUrl, between);
  }
  try {
    await inject(tabId, { files: ['fill.js'] }, documentId);
    const injection = await injectInto(tabId, {
      func: (input) => globalThis.kpaFill(input),
      args: [{ origin: origin || new URL(pageUrl).origin, values }],
    }, documentId);
    return { ...injection.result, listed: documentId, landed: injection.documentId };
  } catch (error) {
    return { refused: String(error) };
  }
}

// Injected: a stand-in for fill.js's `kpaFill` in the extension's world of the
// page, which records what it is called with and keeps any other `kpaFill`
// from taking its place.
function recordFills() {
  globalThis.fillsGot = [];
  Object.defineProperty(globalThis, 'kpaFill', {
    configurable: true,
    set() {},
    get() {
      return (input) => {
        globalThis.fillsGot.push(JSON.parse(JSON.stringify(input)));
        return { written: [], left: [] };
      };
    },
  });
}

// Injected: where the stand-in is, and what it was called with.
function fillsRecorded() {
  return { origin: location.origin, got: globalThis.fillsGot };
}

// The background's own `writeValues`, as `fillLogin` calls it once kpa has
// answered (the test tree's background answers `__write` with it), for a tab
// that has moved to another origin since its fields were found. A stand-in
// `kpaFill` in the page that replaced the document records what it is called
// with, so that a value that reached it shows, and a call made by the test
// first shows that it would.
async function writeAfterMove(tabId, pageUrl, documentId, { values, between }) {
  await moveTab(tabId, pageUrl, between);
  await inject(tabId, { func: recordFills });
  await inject(tabId, { func: (input) => globalThis.kpaFill(input), args: [{ origin: 'control', values }] });
  const control = await inject(tabId, { func: fillsRecorded });
  await inject(tabId, { func: () => { globalThis.fillsGot.length = 0; } });
  const answer = await chrome.runtime.sendMessage({
    type: '__write',
    tabId,
    origin: new URL(pageUrl).origin,
    documentId,
    values,
  });
  return { answer, control, seen: await inject(tabId, { func: fillsRecorded }) };
}

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

// What the content script of the tab's top frame says, once it is there: its
// first answer, or the first that is `until`. A page it never runs in gets an
// error after a while.
async function watched(tabId, until) {
  let answer = null;
  for (let i = 0; i < 100; i++) {
    try {
      answer = await chrome.tabs.sendMessage(tabId, { type: 'has-login-form' }, { frameId: 0 });
    } catch (e) {
      answer = null;
    }
    if (answer && (until === null || answer.present === until)) {
      return answer;
    }
    await sleep(100);
  }
  throw new Error(`the content script said ${JSON.stringify(answer)}`);
}

// Waits until the tab's top frame has no content script to answer.
async function gone(tabId) {
  for (let i = 0; i < 50; i++) {
    try {
      await chrome.tabs.sendMessage(tabId, { type: 'has-login-form' }, { frameId: 0 });
    } catch (e) {
      return { gone: true };
    }
    await sleep(100);
  }
  throw new Error('the content script is still answering');
}

// Waits for the background to have registered the content scripts, for up to
// `seconds`: some, or, given `ids`, exactly those. Of the extension's own: the
// test's witness is registered beside them.
async function registered(seconds, ids) {
  for (let i = 0; i < seconds * 10; i++) {
    const found = (await chrome.scripting.getRegisteredContentScripts())
      .map((script) => script.id)
      .filter((id) => id.startsWith('kpa-'))
      .sort();
    if (ids === null ? found.length > 0 : JSON.stringify(found) === JSON.stringify(ids)) {
      return found;
    }
    await sleep(100);
  }
  throw new Error('the background registered no content script');
}

async function run() {
  const params = new URLSearchParams(location.search);
  const pageUrl = params.get('url');
  if (params.get('mode') === 'registered') {
    // `ids` is a list of ids, as text, which may be empty.
    const ids = params.has('ids') ? params.get('ids').split(',').filter(Boolean).sort() : null;
    return { registered: await registered(Number(params.get('wait') || 10), ids) };
  }
  // The tab is named by its id where the extension can no longer see tabs'
  // URLs, as after the user took the hosts back.
  const tabId = params.has('tab') ? Number(params.get('tab')) : (await tabShowing(pageUrl)).id;
  if (params.get('mode') === 'watch' && params.get('until') === 'gone') {
    return gone(tabId);
  }
  if (params.get('mode') === 'watch') {
    const until = params.has('until') ? params.get('until') === 'true' : null;
    return { watched: await watched(tabId, until), tabId };
  }
  const before = await inject(tabId, { func: inlineStyles });
  if (params.get('reducedMotion')) {
    await inject(tabId, { func: preferReducedMotion });
  }
  // As the background injects it: the finder, then the find script, whose
  // value is the injection's.
  const [{ result: found, documentId }] = await chrome.scripting.executeScript({
    target: { tabId },
    files: ['finder.js', 'find.js'],
  });
  const foundAgain = await inject(tabId, { files: ['finder.js', 'find.js'] });
  const fields = await inject(tabId, { func: outlined, args: [OUTLINE] });
  const fill = params.get('fill');
  const filling = fill && JSON.parse(fill);
  const filled = !filling ? null
    : filling.through === 'background' ? await writeAfterMove(tabId, pageUrl, documentId, filling)
      : await fillPage(tabId, pageUrl, documentId, filling);
  return { found, foundAgain, fields, before, filled };
}

// The result goes to the test's server, since the browsers don't let the test
// read an extension's page.
function report(result) {
  const pageUrl = new URLSearchParams(location.search).get('url');
  return fetch(`${new URL(pageUrl).origin}/result?page=${encodeURIComponent(pageUrl)}`, {
    method: 'POST',
    body: JSON.stringify(result),
  });
}

run().then(report, (error) => report({ error: String(error) }));
