// The extension's one part that talks to kpa. The popup sends it a message,
// it reads the tab's origin from the browser, asks kpa through the native
// messaging host and relays the answer.
//
// A `logins` answer says which `origin` it is for, and with a match carries
// `page`: what the find script found in the tab's page (`{signup, fields}`), or
// null if it couldn't run there, and the `documentId` of that page's document
// if the browser names it. A `search` answer is kpa's, and with `lookAtPage`
// asked for and a result found it carries the same `page` and `documentId`, for
// a page kpa had no login for, where the script hadn't run. A `fill` answer is
// `{written, left}`: the kinds written into the page and those left alone with
// the reason, or an error; the values themselves go no further than the page.
//
// Every answer, kpa's or ours, has kpa's shape: `{v, ok: true, ...}` or
// `{v, ok: false, error, detail?}`. The errors that only the extension can
// raise are `unsupported_page` (the tab isn't an http or https page),
// `origin_changed` (a pick for a page that isn't the one listed), `fill_failed`
// (the script couldn't write into the page) and `host_unavailable` (the browser couldn't start or keep the host: it isn't
// installed, or it exited without answering). The host's own
// `daemon_unreachable` and kpa's errors pass through as they come, a
// `version_mismatch` with the extension's own version added as `extension_v`.

// The version of kpa's browser protocol this extension speaks.
const PROTOCOL_VERSION = 2;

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

// Runs `use` with the origin of the tab's page, or answers that the page is
// not one kpa serves.
async function onTabOrigin(tabId, use) {
  const origin = await originOf(tabId);
  return origin === null ? failure('unsupported_page') : use(origin);
}

async function askKpaAbout(origin, request) {
  const answer = await askKpa({ v: PROTOCOL_VERSION, origin, ...request });
  // kpa's answer carries the version it speaks; the popup needs ours too to
  // say which side is behind.
  if (answer && answer.error === 'version_mismatch') {
    return { ...answer, extension_v: PROTOCOL_VERSION };
  }
  return answer;
}

// Finds the fields a pick would fill in the tab's page and outlines them. The
// page takes the outlines off itself. `page` is null when the script couldn't
// run there. `documentId` names the document it ran in, when the browser says.
async function lookAtPage(tabId) {
  try {
    const [injection] = await chrome.scripting.executeScript({ target: { tabId }, files: ['find.js'] });
    return { page: injection.result || null, documentId: injection.documentId };
  } catch (e) {
    return { page: null };
  }
}

// An answer that went well says which origin it is for, so that a pick can
// tell the page hasn't moved on since, and which document, so that a fill
// goes to that document alone.
//
// The page's fields are looked at only once kpa has a login for the site,
// since the script touches the page.
function listLogins(tabId) {
  return onTabOrigin(tabId, async (origin) => {
    const answer = await askKpaAbout(origin, { op: 'logins' });
    if (!answer.ok) {
      return answer;
    }
    if (answer.logins.length === 0) {
      return { ...answer, origin };
    }
    return { ...answer, origin, ...(await lookAtPage(tabId)) };
  });
}

// A search: kpa answers a typed query with the entries that match it, from every
// unlocked database, whether or not they are for the page. When the popup has
// no look at the page yet (kpa had no login for it, so the script hadn't run),
// `lookAtPage` asks for one once there is something to pick.
function searchEntries(message) {
  const { tabId, query, lookAtPage: asksForPage } = message;
  if (typeof query !== 'string') {
    return Promise.resolve(failure('malformed_request'));
  }
  return onTabOrigin(tabId, async (origin) => {
    const answer = await askKpaAbout(origin, { op: 'search', query });
    if (!answer.ok || !asksForPage || answer.results.length === 0) {
      return answer;
    }
    return { ...answer, ...(await lookAtPage(tabId)) };
  });
}

// The kinds of field a fill can ask kpa for.
const FILL_KINDS = ['username', 'password', 'totp'];

// Whether the tab's page is still at `origin`, for a browser that doesn't name
// documents. It narrows the time in which the tab can move to another origin
// before the values arrive, but doesn't close it.
async function pageIsAt(tabId, origin) {
  const [injection] = await chrome.scripting.executeScript({
    target: { tabId },
    func: () => location.origin,
  });
  return injection.result === origin;
}

// Writes the values into the page. The popup gets which kinds were written and
// which left alone, never the values. The values are sent to the document the
// logins were listed for: an injection into another document fails, so they
// never reach another origin's process. Where the browser names no document,
// the page's origin is checked first.
async function writeValues(tabId, origin, documentId, values) {
  const target = documentId ? { tabId, documentIds: [documentId] } : { tabId };
  try {
    if (!documentId && !(await pageIsAt(tabId, origin))) {
      return failure('origin_changed');
    }
    await chrome.scripting.executeScript({ target, files: ['fill.js'] });
    const [injection] = await chrome.scripting.executeScript({
      target,
      func: (input) => globalThis.kpaFill(input),
      args: [{ origin, values }],
    });
    return { v: PROTOCOL_VERSION, ok: true, ...injection.result };
  } catch (e) {
    // A tab that moved to another origin is the likely reason.
    if ((await originOf(tabId)) !== origin) {
      return failure('origin_changed');
    }
    return failure('fill_failed', String(e.message || e));
  }
}

// A pick: the origin is read again, and if it isn't the one the popup listed
// the logins for, the popup lists again instead of filling.
function fillLogin(message) {
  const { tabId, origin: listedOrigin, documentId, db, uuid, fields, fromSearch } = message;
  const asksForFields = Array.isArray(fields) && fields.length > 0
    && fields.every((kind) => FILL_KINDS.includes(kind));
  const wellFormed = asksForFields
    && (documentId === undefined || typeof documentId === 'string')
    && (fromSearch === undefined || typeof fromSearch === 'boolean');
  if (!wellFormed) {
    return Promise.resolve(failure('malformed_request'));
  }
  return onTabOrigin(tabId, async (origin) => {
    if (origin !== listedOrigin) {
      return failure('origin_changed');
    }
    // A login found by a search needn't be for the page's URL: kpa skips that
    // rule for it, and only that.
    const request = { op: 'fill', db, uuid, fields, ...(fromSearch && { from_search: true }) };
    const answer = await askKpaAbout(origin, request);
    return answer.ok ? writeValues(tabId, origin, documentId, answer.values) : answer;
  });
}

function handle(message) {
  switch (message.type) {
    case 'logins':
      return listLogins(message.tabId);
    case 'unlock':
      return onTabOrigin(message.tabId, (origin) => askKpaAbout(origin, { op: 'unlock', db: message.db }));
    case 'search':
      return searchEntries(message);
    case 'fill':
      return fillLogin(message);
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

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (!isPopup(sender)) {
    return false;
  }
  handle(message).then(sendResponse);
  // The answer comes later. If the popup has gone by then, the browser drops
  // it, and the request has run to its end all the same.
  return true;
});
