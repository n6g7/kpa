// Part of the test extension only: a page of it that injects the shipped
// find script into the tab showing a test page, as the background does once
// kpa has matched a login, and reports what it did to the test. The outlines
// are left on the page: the test takes the focus back to the page, as closing
// the popup does, and checks they go. The tab's access comes from the test manifest's host
// permission, standing in for the toolbar click.
//
// The test page's URL is the `url` parameter.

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

async function inject(tabId, details) {
  const [injection] = await chrome.scripting.executeScript({ target: { tabId }, ...details });
  return injection.result;
}

// Injected: makes the extension's world report that the user asked for less
// motion, as the browser would if they had.
function preferReducedMotion() {
  const matchMedia = window.matchMedia.bind(window);
  window.matchMedia = (query) => (query.includes('prefers-reduced-motion')
    ? { matches: true, media: query }
    : matchMedia(query));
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

async function run() {
  const params = new URLSearchParams(location.search);
  const tabId = (await tabShowing(params.get('url'))).id;
  const before = await inject(tabId, { func: inlineStyles });
  if (params.get('reducedMotion')) {
    await inject(tabId, { func: preferReducedMotion });
  }
  const found = await inject(tabId, { files: ['find.js'] });
  const foundAgain = await inject(tabId, { files: ['find.js'] });
  const fields = await inject(tabId, { func: outlined, args: [OUTLINE] });
  return { found, foundAgain, fields, before };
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
