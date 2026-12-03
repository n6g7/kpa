// Part of the test extension only: a page of it that stands in for the popup.
// It sends the background one message about the tab showing the test page,
// as the popup does (the tab id is the one thing it adds), and reports the
// answer to the test's server. The tab's access comes from the test manifest's
// host permission, standing in for the toolbar click.
//
// The parameters: `url` the test page's URL, `id` what the result is posted
// under, `msg` the message, as JSON.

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
  const tab = await tabShowing(params.get('url'));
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
