// The extension's one part that talks to kpa. The popup sends it a message,
// it reads the tab's origin from the browser, asks kpa through the native
// messaging host and relays the answer.
//
// A `logins` answer with a match carries `page`: what the find script found in
// the tab's page (`{signup, fields}`), or null if it couldn't run there.
//
// Every answer, kpa's or ours, has kpa's shape: `{v, ok: true, ...}` or
// `{v, ok: false, error, detail?}`. The errors that only the extension can
// raise are `unsupported_page` (the tab isn't an http or https page) and
// `host_unavailable` (the browser couldn't start or keep the host: it isn't
// installed, or it exited without answering). The host's own
// `daemon_unreachable` and kpa's errors pass through as they come, a
// `version_mismatch` with the extension's own version added as `extension_v`.

// The version of kpa's browser protocol this extension speaks.
const PROTOCOL_VERSION = 1;

// The name of the native messaging host, `name` in its manifest.
const HOST_NAME = 'kpa';

function failure(error, detail) {
  const answer = { v: PROTOCOL_VERSION, ok: false, error };
  if (detail) {
    answer.detail = detail;
  }
  return answer;
}

// One request, one native messaging connection: the browser starts the host
// for it, and the connection closes once the host has answered. The open
// connection is also what keeps this script running while kpa takes its time
// to answer, as an unlock does, whether or not the popup is still there.
function askKpa(request) {
  return new Promise((resolve) => {
    let answered = false;
    let port;
    try {
      port = chrome.runtime.connectNative(HOST_NAME);
      port.onMessage.addListener((answer) => {
        answered = true;
        port.disconnect();
        resolve(answer);
      });
      port.onDisconnect.addListener(() => {
        // Firefox reports the reason on the port, Chromium in lastError.
        const reason = (port.error && port.error.message) ||
          (chrome.runtime.lastError && chrome.runtime.lastError.message);
        if (!answered) {
          resolve(failure('host_unavailable', reason));
        }
      });
      port.postMessage(request);
    } catch (e) {
      resolve(failure('host_unavailable', String(e)));
    }
  });
}

// The origin of the page the tab shows, from the browser's own record of the
// tab and never from the page. Null for anything but an http or https page,
// and for a tab that is gone.
async function originOf(tabId) {
  let url;
  try {
    const tab = await chrome.tabs.get(tabId);
    url = new URL(tab.url);
  } catch (e) {
    return null;
  }
  return url.protocol === 'http:' || url.protocol === 'https:' ? url.origin : null;
}

async function askAboutTab(tabId, request) {
  const origin = await originOf(tabId);
  if (origin === null) {
    return failure('unsupported_page');
  }
  const answer = await askKpa({ v: PROTOCOL_VERSION, origin, ...request });
  // kpa's answer carries the version it speaks; the popup needs ours too to
  // say which side is behind.
  if (answer && answer.error === 'version_mismatch') {
    return { ...answer, extension_v: PROTOCOL_VERSION };
  }
  return answer;
}

// The tabs whose page holds outlines, and the popups open. The outlines go
// when the last popup closes.
const outlinedTabs = new Set();
const openPopups = new Set();

// Finds the fields a pick would fill in the tab's page and outlines them, for
// as long as a popup is open. Null when the script couldn't run in the page.
async function lookAtPage(tabId) {
  try {
    const [injection] = await chrome.scripting.executeScript({ target: { tabId }, files: ['find.js'] });
    outlinedTabs.add(tabId);
    if (openPopups.size === 0) {
      await clearOutlines();
    }
    return injection.result || null;
  } catch (e) {
    return null;
  }
}

async function clearOutlines() {
  const tabIds = [...outlinedTabs];
  outlinedTabs.clear();
  await Promise.all(tabIds.map((tabId) => chrome.scripting
    .executeScript({ target: { tabId }, files: ['clear.js'] })
    .catch(() => {})));
}

// The page's fields are looked at only once kpa has a login for the site,
// since the script touches the page.
async function listLogins(tabId) {
  const answer = await askAboutTab(tabId, { op: 'logins' });
  if (!answer.ok || answer.logins.length === 0) {
    return answer;
  }
  return { ...answer, page: await lookAtPage(tabId) };
}

function handle(message) {
  switch (message.type) {
    case 'logins':
      return listLogins(message.tabId);
    case 'unlock':
      return askAboutTab(message.tabId, { op: 'unlock', db: message.db });
    default:
      return Promise.resolve(failure('malformed_request'));
  }
}

// Only the extension's own popup may ask. A script running in a web page is
// an internal sender too, and has a tab; the popup has none, and its URL is
// the popup page's.
function isPopup(sender) {
  return !sender.tab && sender.url === chrome.runtime.getURL('popup.html');
}

chrome.runtime.onConnect.addListener((port) => {
  if (!isPopup(port.sender)) {
    port.disconnect();
    return;
  }
  openPopups.add(port);
  port.onDisconnect.addListener(() => {
    openPopups.delete(port);
    if (openPopups.size === 0) {
      clearOutlines();
    }
  });
});

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (!isPopup(sender)) {
    return false;
  }
  handle(message).then(sendResponse);
  // The answer comes later. If the popup has gone by then, the browser drops
  // it, and the request has run to its end all the same.
  return true;
});
