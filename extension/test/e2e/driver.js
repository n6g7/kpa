// Part of the test extension only: a page of it that stands in for the popup.
// It sends the background one message about the tab showing the test page,
// as the popup does (the tab id is the one thing it adds), and reports the
// answer to the test's server. The tab's access comes from the test manifest's
// host permission, standing in for the toolbar click, and for the user
// allowing the extension to look at every page in its settings.
//
// The parameters: `url` the test page's URL, `id` what the result is posted
// under, `msg` the message, as JSON. With `badge` (`wait` or `quiet`) it
// reports the tab's badge instead of sending a message; with `registered` the
// ids of the content scripts the background has registered, once it has.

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

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

// The badge on the toolbar icon of a tab: its text and the two colours.
async function badgeOf(tabId) {
  const [text, color, textColor] = await Promise.all([
    chrome.action.getBadgeText({ tabId }),
    chrome.action.getBadgeBackgroundColor({ tabId }),
    chrome.action.getBadgeTextColor({ tabId }),
  ]);
  return { text, color, textColor };
}

// The badge once it shows something (`wait`), or after a quiet while in which
// the extension has had time to show one, if it was going to (`quiet`).
async function badge(tabId, when) {
  if (when === 'quiet') {
    await sleep(2500);
    return badgeOf(tabId);
  }
  let shown = await badgeOf(tabId);
  for (let i = 0; i < 150 && shown.text === ''; i++) {
    await sleep(100);
    shown = await badgeOf(tabId);
  }
  return shown;
}

// Waits for the background to have registered the badge's content script and
// passkeys' two, which it does once the extension starts, so that the pages
// opened next get them.
async function registered() {
  for (let i = 0; i < 150; i++) {
    // The extension's own: the test's witness is registered beside them.
    const scripts = (await chrome.scripting.getRegisteredContentScripts())
      .map((script) => script.id)
      .filter((id) => id.startsWith('kpa-'))
      .sort();
    if (scripts.length >= 3) {
      return scripts;
    }
    await sleep(100);
  }
  throw new Error('the background registered no content script');
}

async function run() {
  const params = new URLSearchParams(location.search);
  if (params.get('registered')) {
    return registered();
  }
  const tab = await tabShowing(params.get('url'));
  if (params.get('badge')) {
    return badge(tab.id, params.get('badge'));
  }
  return chrome.runtime.sendMessage({ ...JSON.parse(params.get('msg')), tabId: tab.id });
}

// The result goes to the test's server, since the browsers don't let the test
// read an extension's page.
function report(result) {
  const params = new URLSearchParams(location.search);
  return fetch(`${new URL(params.get('url')).origin}/result?page=${encodeURIComponent(params.get('id'))}`, {
    method: 'POST',
    body: JSON.stringify(result),
  });
}

run().then(report, (error) => report({ error: String(error) }));
