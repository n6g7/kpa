// Passkeys, in the background: a page's request to sign in with a passkey, for
// the user who has turned them on in the settings page and allowed the extension
// to look at every page. Chromium's service worker loads this file from
// background.js, and Firefox's manifest lists it after it, so both share one
// scope: this file uses background.js's `askKpa`, `failure`, `originOf`,
// `featureIsOn` and the rest, and background.js uses none of this.
//
// A request reaches kpa through two content scripts of the extension's,
// registered while passkeys run (the setting is on and the permissions are
// held): the page script (passkey-page.js), in the page's own world, which
// replaces `navigator.credentials.get` and hands the request to the relay
// (passkey-relay.js), in the extension's world, which holds one connection to
// this script for each request, until the answer comes. They run in every frame
// of the pages kpa serves: those of https, and those of http on `localhost` and
// the names under it, which browsers treat as secure. Pages already open when
// passkeys are turned on get them at their next load, since the page script has
// to be there before the page's own; turning passkeys off tells the relays in
// open pages to stop, and their pages' requests are the browser's from then on.
//
// A relay's connection carries one message, `{challenge, allow, rpId?,
// waiting?}`, base64url for the challenge and the credential ids, `rpId` exactly
// as the page wrote it, and `waiting` when the page asked as it loaded and waits
// for a passkey to be picked, which kpa is told. The answer is kpa's, `{v, ok,
// ...}`, or ours: an `unsupported_page` (the frame's or the tab's page isn't
// http or https), a `site_mismatch` (the frame is of another origin than the
// tab's, which kpa would answer the same), a `busy` or a `malformed_request`.
// The relay takes from it the assertion or a refusal, and for any other answer
// the page script leaves the request to the browser; for a page that waits it
// takes the assertion alone. A request that comes while passkeys don't run, or
// from anything but a relay, is dropped with no answer: its connection closes.
//
// The origins are the browser's: the frame's from the URL of the frame the
// connection came from, the top-level page's from the tab. Both are sent to kpa,
// which checks them against each other and against the site's id. Whether the
// document may ask at all, a sandboxed one or a frame of another origin, is the
// relay's to say, since the page can't reach its world.
//
// When the relay closes its connection, the page having ended its request or
// gone, the request's native messaging connection closes, which ends kpa's
// prompt. So a prompt never outlives its page.
//
// Each request starts the host and asks kpa, and a page can ask as fast as it
// likes, so a tab has one request at kpa at a time: one that comes while another
// of the tab is held or at kpa is answered `busy` at once, and the next is
// started no sooner than `PASSKEY_GAP_MS` after the one before it started, and
// held until then, as a refresh of the badge is.

const PASSKEY_SCRIPTS = [
  { id: 'kpa-passkey-page', js: ['passkey-page.js'], world: 'MAIN' },
  { id: 'kpa-passkey-relay', js: ['passkey-relay.js'], world: 'ISOLATED' },
].map((script) => ({
  ...script,
  matches: ['https://*/*', 'http://localhost/*', 'http://*.localhost/*'],
  allFrames: true,
  runAt: 'document_start',
}));

const PASSKEY_GAP_MS = 500;

const passkeysAreOn = () => featureIsOn('passkeys', false);

// Registers the page script and the relay for the pages to come.
async function startPasskeys() {
  const registered = await registeredAmong(PASSKEY_SCRIPTS.map((script) => script.id));
  if (registered.length > 0) {
    await chrome.scripting.unregisterContentScripts({ ids: registered });
  }
  await chrome.scripting.registerContentScripts(PASSKEY_SCRIPTS);
}

// Unregisters them, and tells the relays in open pages to stop.
async function stopPasskeys() {
  const registered = await registeredAmong(PASSKEY_SCRIPTS.map((script) => script.id));
  if (registered.length === 0) {
    return;
  }
  await chrome.scripting.unregisterContentScripts({ ids: registered });
  for (const tab of await chrome.tabs.query({})) {
    worked(chrome.tabs.sendMessage(tab.id, { type: 'stop-passkeys' }));
  }
}

// Brings the scripts in line with the setting and the permissions, one change at
// a time, so changes close together end as the last of them.
let syncingPasskeys = Promise.resolve();
function syncPasskeyScripts() {
  syncingPasskeys = syncingPasskeys.then(async () => {
    try {
      await ((await passkeysAreOn()) ? startPasskeys() : stopPasskeys());
    } catch (e) {
      // Nothing to show for a failure here: passkey requests are the browser's.
    }
  });
  return syncingPasskeys;
}

// The tabs with a passkey request held or at kpa, or begun less than the gap
// ago: whether the tab has one, and when the last began. Dropped once the tab
// has neither, when the next request comes.
const passkeyTabs = new Map();

// The tab's place for a request, or null if it has one under way.
function takePlace(tabId) {
  for (const [id, place] of passkeyTabs) {
    if (!place.busy && Date.now() - place.began >= PASSKEY_GAP_MS) {
      passkeyTabs.delete(id);
    }
  }
  const place = passkeyTabs.get(tabId) || { began: -Infinity };
  if (place.busy) {
    return null;
  }
  place.busy = true;
  passkeyTabs.set(tabId, place);
  return place;
}

// Whether a message is the one a relay sends.
function isSignIn(message) {
  return Boolean(message)
    && typeof message.challenge === 'string'
    && Array.isArray(message.allow) && message.allow.every((id) => typeof id === 'string')
    && (message.rpId === undefined || typeof message.rpId === 'string')
    && (message.waiting === undefined || message.waiting === true);
}

// What kpa is asked for a relay's message, from a frame of the tab's page.
function signInRequest(origin, message) {
  return {
    v: PROTOCOL_VERSION,
    op: 'passkey_sign_in',
    origin,
    top_origin: origin,
    // The site's id as the page named it, never rewritten: kpa compares it byte
    // for byte with the origin's host.
    site: message.rpId === undefined ? new URL(origin).hostname : message.rpId,
    allow: message.allow,
    challenge: message.challenge,
    ...(message.waiting === true && { waiting: true }),
  };
}

// The answer to a relay's message, or null if there is none to give: passkeys
// don't run, or the request ended (`ended` aborted) before kpa answered. What
// costs nothing to say is said before anything is awaited, so that a flood of
// requests costs the extension no more than it costs the page.
async function passkeyAnswer(sender, message, ended) {
  if (!isSignIn(message)) {
    return failure('malformed_request');
  }
  const tabId = sender.tab.id;
  const place = takePlace(tabId);
  if (place === null) {
    return failure('busy');
  }
  try {
    if (!(await passkeysAreOn())) {
      return null;
    }
    const frameOrigin = originOfUrl(sender.url);
    const topOrigin = await originOf(tabId);
    if (frameOrigin === null || topOrigin === null) {
      return failure('unsupported_page');
    }
    if (frameOrigin !== topOrigin) {
      return failure('site_mismatch');
    }
    const wait = place.began + PASSKEY_GAP_MS - Date.now();
    if (wait > 0) {
      await new Promise((resolve) => setTimeout(resolve, wait));
    }
    if (ended.aborted) {
      return null;
    }
    place.began = Date.now();
    const answer = await askKpa(signInRequest(frameOrigin, message), ended);
    return ended.aborted ? null : answer;
  } finally {
    place.busy = false;
  }
}

// Whether a connection is a relay's, in a frame of a tab showing an http or
// https page.
function isRelay(port) {
  const { sender } = port;
  return port.name === 'passkey'
    && Boolean(sender) && sender.id === chrome.runtime.id
    && Boolean(sender.tab) && Number.isInteger(sender.frameId)
    && /^https?:\/\//.test(sender.url || '');
}

function onRelayConnect(port) {
  if (!isRelay(port)) {
    port.disconnect();
    return;
  }
  const ending = new AbortController();
  port.onDisconnect.addListener(() => ending.abort());
  let taken = false;
  port.onMessage.addListener(async (message) => {
    if (taken) {
      return;
    }
    taken = true;
    const answer = await passkeyAnswer(port.sender, message, ending.signal);
    if (ending.signal.aborted) {
      return;
    }
    if (answer === null) {
      port.disconnect();
    } else {
      // The relay closes the connection once it has the answer.
      port.postMessage(answer);
    }
  });
}

chrome.runtime.onConnect.addListener(onRelayConnect);
chrome.runtime.onStartup.addListener(syncPasskeyScripts);
chrome.runtime.onInstalled.addListener(syncPasskeyScripts);
chrome.permissions.onAdded.addListener(syncPasskeyScripts);
chrome.permissions.onRemoved.addListener(syncPasskeyScripts);
chrome.storage.onChanged.addListener((changes, area) => {
  if (area === 'local' && 'passkeys' in changes) {
    syncPasskeyScripts();
  }
});
