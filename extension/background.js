// The extension's one part that talks to kpa. The popup sends it a message,
// it reads the tab's origin from the browser, asks kpa through the native
// messaging host and relays the answer.
//
// It also owns the toolbar icon's badge, for the user who has turned it on in
// the settings page and allowed the extension to look at every page: the
// content script (watch.js) tells it when a page's login form comes or goes,
// and it shows how many logins kpa has for the tab's origin.
//
// And it takes a page's request to sign in with a passkey, for the user who has
// turned that on in the settings page too: the relay (passkey-relay.js), a
// content script of the page's, holds a connection to it for each request, and
// it asks kpa for a sign-in for the page's origin, which it reads from the
// browser. See "Passkeys" below.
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
// A login that asks for the username on one page and the password on the next
// is two picks. After a pick that wrote a username and nothing more, the next
// `logins` answer for the tab says which entry it was, as `previous: {db,
// uuid}`, if kpa lists that entry for the new page too. See "The pick that
// carries over" below.
//
// Every answer, kpa's or ours, has kpa's shape: `{v, ok: true, ...}` or
// `{v, ok: false, error, detail?}`. The errors that only the extension can
// raise are `unsupported_page` (the tab isn't an http or https page),
// `origin_changed` (a pick for a page that isn't the one listed), `fill_failed`
// (the script couldn't write into the page), `host_unavailable` (the browser couldn't start or keep the host: it isn't
// installed, or it exited without answering) and `busy` (a request for a
// passkey while another of the tab's is under way). The host's own
// `daemon_unreachable` and kpa's errors pass through as they come, a
// `version_mismatch` with the extension's own version added as `extension_v`.

// The version of kpa's browser protocol this extension speaks.
const PROTOCOL_VERSION = 3;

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
//
// A request whose `signal` aborts closes the connection with no answer to wait
// for: the host, seeing the browser close it, ends the request with kpa, and a
// passkey sign-in's prompt with it.
function askKpa(request, signal) {
  return new Promise((resolve) => {
    let answered = false;
    let port;
    if (signal && signal.aborted) {
      resolve(failure('host_unavailable', 'the request ended'));
      return;
    }
    try {
      port = chrome.runtime.connectNative(HOST_NAME);
      if (signal) {
        signal.addEventListener('abort', () => {
          answered = true;
          port.disconnect();
          resolve(failure('host_unavailable', 'the request ended'));
        }, { once: true });
      }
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

// The origin of an http or https URL, and null for anything else.
function originOfUrl(text) {
  let url;
  try {
    url = new URL(text);
  } catch (e) {
    return null;
  }
  return url.protocol === 'http:' || url.protocol === 'https:' ? url.origin : null;
}

// The origin of the page the tab shows, from the browser's own record of the
// tab and never from the page. Null for anything but an http or https page,
// and for a tab that is gone.
async function originOf(tabId) {
  try {
    return originOfUrl((await chrome.tabs.get(tabId)).url);
  } catch (e) {
    return null;
  }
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
    const [injection] = await chrome.scripting.executeScript({ target: { tabId }, files: ['finder.js', 'find.js'] });
    if (!injection.result) {
      // The script ended without its answer: an error of its own shows in the
      // page's console, under the extension's.
      console.warn('kpa: the find script gave no result for the tab');
    }
    return { page: injection.result || null, documentId: injection.documentId };
  } catch (e) {
    console.warn('kpa: the find script could not run in the tab:', e);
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
    const previous = await previousPick(tabId);
    const listed = previous && answer.logins.some((login) => sameEntry(login, previous));
    return { ...answer, origin, ...(listed && { previous }), ...(await lookAtPage(tabId)) };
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
    if (!answer.ok) {
      return answer;
    }
    const filled = await writeValues(tabId, origin, documentId, answer.values);
    if (filled.ok) {
      await carryOver(tabId, { db, uuid }, filled.written || []);
    }
    return filled;
  });
}

// The pick that carries over.
//
// A pick that wrote a username and nothing more is kept for the tab, as the
// entry's database and uuid and the time, for `REMEMBER_MS`: the next page is
// likely the password's, and the popup puts that entry first. A pick that wrote
// a password or a code leaves nothing more to do, and clears it; a pick that
// wrote nothing leaves it as it was. No title, username or value is kept.
//
// It is kept in the browser's session storage: in memory, never on disk, gone
// when the browser quits, and which no page or content script reaches. A tab's
// id isn't used again within a browser session, so a pick is never offered to
// another tab, and nothing listens for tabs closing: every write drops the
// picks that have expired, those of closed tabs among them.

const REMEMBER_MS = 5 * 60 * 1000;

const KEY_PREFIX = 'pick-';
const pickKey = (tabId) => `${KEY_PREFIX}${tabId}`;

const sameEntry = (login, pick) => login.db === pick.db && login.uuid === pick.uuid;

// Whether what the storage holds is a pick, and a recent one.
function isRecentPick(pick) {
  if (!pick || typeof pick.db !== 'string' || typeof pick.uuid !== 'string') {
    return false;
  }
  const age = Date.now() - pick.at;
  return age >= 0 && age <= REMEMBER_MS;
}

function forget(tabId) {
  return worked(chrome.storage.session.remove(pickKey(tabId)));
}

// Drops the picks of every tab that have expired.
async function prune() {
  try {
    const items = await chrome.storage.session.get(null);
    const expired = Object.keys(items).filter((key) => key.startsWith(KEY_PREFIX) && !isRecentPick(items[key]));
    if (expired.length > 0) {
      await chrome.storage.session.remove(expired);
    }
  } catch (e) {
    // What is left is dropped by the next write, and offered to no one.
  }
}

// The entry picked on the tab's previous page, or null: none, or too long ago.
async function previousPick(tabId) {
  const key = pickKey(tabId);
  let pick;
  try {
    pick = (await chrome.storage.session.get(key))[key];
  } catch (e) {
    return null;
  }
  if (!isRecentPick(pick)) {
    return null;
  }
  return { db: pick.db, uuid: pick.uuid };
}

// What a pick of the entry that wrote the kinds `written` leaves for the next
// page.
async function carryOver(tabId, { db, uuid }, written) {
  if (written.length === 0) {
    return;
  }
  await prune();
  if (written.some((kind) => kind !== 'username')) {
    await forget(tabId);
  } else {
    await worked(chrome.storage.session.set({ [pickKey(tabId)]: { db, uuid, at: Date.now() } }));
  }
}

// An unlock. Once the database is open the tab's badge may count more logins,
// which is looked at without the popup waiting for it.
function unlock(tabId, db) {
  return onTabOrigin(tabId, async (origin) => {
    const answer = await askKpaAbout(origin, { op: 'unlock', db });
    if (answer.ok) {
      refreshBadge(tabId);
    }
    return answer;
  });
}

// The content scripts.
//
// Two features of the extension run a content script in pages, each while the
// user has turned it on and the extension holds the optional host permissions
// below: the badge, which registers one for every http and https page, and
// passkeys, which register two (see "Passkeys"). The settings page keeps each
// setting in `storage.local`, `badge` and `passkeys`, booleans, and asks the
// browser for the permissions, or gives them back once both are off. Each can
// change on its own: the user can take the permissions back, or allow them
// again, in the browser's own settings. Nothing else is kept here between runs,
// but the throttles on refreshes and on passkey requests below: the content
// script holds whether its page has a login form, the browser the badge, kpa
// the logins.
//
// The badge.
//
// The badge runs while the setting is on and the permissions are held. While it
// does, the content script is registered for every http and https page;
// otherwise it isn't, and none of this runs.

// What the settings page asks for, as in the manifest's
// `optional_host_permissions`.
const SITES = { origins: ['http://*/*', 'https://*/*'] };

// The content script, which needs finder.js loaded before it.
const WATCH = { id: 'kpa-watch', files: ['finder.js', 'watch.js'] };

// The middle light of a password field's halo in the page, between its outline
// orange and its yellow accent (find.js; a test keeps the two equal, since the
// background can't load that script), with dark text, which white on it is too
// faint for.
const BADGE_COLOR = '#f29d04';
const BADGE_TEXT_COLOR = '#1b1b1f';

// Resolves whether the promise worked, never rejecting: a tab can close, or
// have no content script, under any call below.
async function worked(promise) {
  try {
    await promise;
    return true;
  } catch (e) {
    return false;
  }
}

// Whether a feature runs: the user has turned it on, and has let the extension
// look at every page. `whenNotStored` is what a setting that was never stored
// counts as: an install that held the permissions before the badge's setting
// was stored keeps its badge, and one that never turned passkeys on has them
// off. The settings page applies the same rules to what its switches show.
async function featureIsOn(setting, whenNotStored) {
  try {
    if (!(await chrome.permissions.contains(SITES))) {
      return false;
    }
    const stored = (await chrome.storage.local.get(setting))[setting];
    return stored === undefined ? whenNotStored : stored === true;
  } catch (e) {
    return false;
  }
}

const badgeIsOn = () => featureIsOn('badge', true);
const passkeysAreOn = () => featureIsOn('passkeys', false);

// The ids among `ids` of the content scripts the background has registered.
async function registeredAmong(ids) {
  const scripts = await chrome.scripting.getRegisteredContentScripts({ ids });
  return scripts.map((script) => script.id);
}

// Registers the content script for the pages to come, and runs it in the
// pages already open, which would show no badge until reloaded otherwise.
async function startWatching() {
  const registered = await registeredAmong([WATCH.id]);
  if (registered.length > 0) {
    await chrome.scripting.unregisterContentScripts({ ids: registered });
  }
  await chrome.scripting.registerContentScripts([{
    id: WATCH.id,
    matches: SITES.origins,
    js: WATCH.files,
    runAt: 'document_idle',
  }]);
  for (const tab of await chrome.tabs.query({ url: SITES.origins })) {
    worked(chrome.scripting.executeScript({ target: { tabId: tab.id }, files: WATCH.files }));
  }
}

// Unregisters the content script, stops the copies running in open pages and
// clears every badge. A user whose badge never ran has nothing registered, and
// the tabs are left alone.
async function stopWatching() {
  const registered = await registeredAmong([WATCH.id]);
  if (registered.length === 0) {
    return;
  }
  await chrome.scripting.unregisterContentScripts({ ids: registered });
  for (const tab of await chrome.tabs.query({})) {
    worked(chrome.tabs.sendMessage(tab.id, { type: 'stop' }));
    worked(chrome.action.setBadgeText({ tabId: tab.id, text: '' }));
  }
}

// Passkeys: the page script and its relay, registered for the pages to come
// (see "Passkeys"), and unregistered with the relays in open pages told to stop.
async function startPasskeys() {
  const registered = await registeredAmong(PASSKEY_SCRIPTS.map((script) => script.id));
  if (registered.length > 0) {
    await chrome.scripting.unregisterContentScripts({ ids: registered });
  }
  await chrome.scripting.registerContentScripts(PASSKEY_SCRIPTS);
}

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

// Brings the content scripts in line with the settings and the permissions,
// one change at a time, so changes close together end as the last of them.
let syncing = Promise.resolve();
function syncContentScripts() {
  syncing = syncing.then(async () => {
    for (const [isOn, start, stop] of [
      [badgeIsOn, startWatching, stopWatching],
      [passkeysAreOn, startPasskeys, stopPasskeys],
    ]) {
      try {
        await ((await isOn()) ? start() : stop());
      } catch (e) {
        // Nothing to show for a failure here: no content script, no badge,
        // and passkey requests are the browser's.
      }
    }
  });
  return syncing;
}

// Whether the content script of the tab's page, in its top frame, says the
// page has a login form. A tab with no content script says no.
async function hasLoginForm(tabId) {
  try {
    const reply = await chrome.tabs.sendMessage(tabId, { type: 'has-login-form' }, { frameId: 0 });
    return Boolean(reply && reply.present);
  } catch (e) {
    return false;
  }
}

// Shows the count as the tab's badge, and no badge for none.
function showBadge(tabId, count) {
  if (count === 0) {
    worked(chrome.action.setBadgeText({ tabId, text: '' }));
    return;
  }
  worked(chrome.action.setBadgeText({ tabId, text: count > 99 ? '99+' : String(count) }));
  worked(chrome.action.setBadgeBackgroundColor({ tabId, color: BADGE_COLOR }));
  worked(chrome.action.setBadgeTextColor({ tabId, color: BADGE_TEXT_COLOR }));
}

// Counts the logins kpa has for the tab's origin, from the unlocked databases,
// if the tab's page has a login form: kpa is asked only then. Anything else is
// no badge, kpa's errors included: a locked database adds nothing, and a
// screen that is locked (`no_display`) shows nothing. The page can have moved
// on while kpa answered, so the origin and the form are looked at again, and a
// badge for a page that is gone isn't set. Never rejects.
async function countBadge(tabId) {
  try {
    if (!(await badgeIsOn())) {
      return;
    }
    const origin = await originOf(tabId);
    if (origin === null || !(await hasLoginForm(tabId))) {
      showBadge(tabId, 0);
      return;
    }
    const answer = await askKpaAbout(origin, { op: 'logins' });
    const count = answer.ok && Array.isArray(answer.logins) ? answer.logins.length : 0;
    if ((await originOf(tabId)) === origin && (await hasLoginForm(tabId))) {
      showBadge(tabId, count);
    }
  } catch (e) {
    // The badge is a courtesy: whatever went wrong, it is left as it was.
  }
}

// The shortest time between two requests for one tab's badge to start. Each
// one starts a host process and asks kpa, and a page can make its content
// script ask for a refresh as fast as it can add and remove a login form, so
// a tab's refreshes are coalesced: one runs at a time, and what is asked for
// meanwhile is one more run, started once the one before it is over and the
// gap since its start has passed. The badge then ends as the last ask wants
// it, and kpa hears from a tab twice a second at most.
const BADGE_GAP_MS = 500;

// The tabs with a refresh running or in its gap, each with whether another has
// been asked for since it started. A tab is here only while it has one, so
// nothing outlives it; the throttle starts over if the browser restarts this
// script.
const badgeRuns = new Map();

function refreshBadge(tabId) {
  const run = badgeRuns.get(tabId);
  if (run) {
    run.again = true;
    return;
  }
  const fresh = { running: false, waiting: false, again: false };
  badgeRuns.set(tabId, fresh);
  startBadgeRun(tabId, fresh);
}

function startBadgeRun(tabId, run) {
  run.again = false;
  run.running = true;
  run.waiting = true;
  setTimeout(() => {
    run.waiting = false;
    endBadgeRun(tabId, run);
  }, BADGE_GAP_MS);
  countBadge(tabId).finally(() => {
    run.running = false;
    endBadgeRun(tabId, run);
  });
}

// Once the run is over and its gap has passed: the next run, or the tab is
// forgotten.
function endBadgeRun(tabId, run) {
  if (run.running || run.waiting) {
    return;
  }
  if (run.again) {
    startBadgeRun(tabId, run);
  } else {
    badgeRuns.delete(tabId);
  }
}

// Passkeys.
//
// A page's request to sign in with a passkey reaches kpa through two content
// scripts of the extension's, registered while passkeys run (the setting is on
// and the permissions are held): the page script (passkey-page.js), in the
// page's own world, which replaces `navigator.credentials.get` and hands the
// request to the relay (passkey-relay.js), which is in the extension's world
// and holds one connection to this script for each request, until the answer
// comes. They run in every frame of the pages kpa serves: those of https, and
// those of http on `localhost` and the names under it, which browsers treat as
// secure. Pages already open when passkeys are turned on get them at their next
// load, since the page script has to be there before the page's own; turning
// passkeys off tells the relays in open pages to stop, and their pages' requests
// are the browser's from then on.
//
// A relay's connection carries one message, `{type: 'sign-in', challenge,
// allow, rpId?}`, base64url for the challenge and the credential ids, and
// `rpId` exactly as the page wrote it. The answer is kpa's, `{v, ok, ...}`, or
// ours: an `unsupported_page` (the frame's or the tab's page isn't http or
// https), a `site_mismatch` (the frame is of another origin than the tab's,
// which kpa would answer the same), a `busy` or a `malformed_request`. The relay
// takes from it the assertion or a refusal, and for any other answer the page
// script leaves the request to the browser. A request that comes while passkeys
// don't run, or from anything but a relay, is dropped with no answer: its
// connection closes.
//
// The origins are the browser's: the frame's from the URL of the frame the
// connection came from, the top-level page's from the tab. Both are sent to kpa,
// which checks them against each other and against the site's id.
//
// When the relay closes its connection, the page having ended its request or
// gone, the request's native messaging connection closes, which ends kpa's
// prompt. So a prompt never outlives its page.
//
// Each request starts the host and asks kpa, and a page can ask as fast as it
// likes, so a tab has one request at kpa at a time: one that comes while another
// of the tab is held or at kpa is answered `busy` at once, and the next
// is started no sooner than `PASSKEY_GAP_MS` after the one before it started,
// and held until then, as a refresh of the badge is.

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
  return Boolean(message) && message.type === 'sign-in'
    && typeof message.challenge === 'string'
    && Array.isArray(message.allow) && message.allow.every((id) => typeof id === 'string')
    && (message.rpId === undefined || typeof message.rpId === 'string');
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
  };
}

// The answer to a relay's message, or null if there is none to give: passkeys
// don't run, or the request ended (`ended` aborted) before kpa answered.
async function passkeyAnswer(sender, message, ended) {
  if (!(await passkeysAreOn())) {
    return null;
  }
  if (!isSignIn(message)) {
    return failure('malformed_request');
  }
  const tabId = sender.tab.id;
  const frameOrigin = originOfUrl(sender.url);
  const topOrigin = await originOf(tabId);
  if (frameOrigin === null || topOrigin === null) {
    return failure('unsupported_page');
  }
  if (frameOrigin !== topOrigin) {
    return failure('site_mismatch');
  }
  const place = takePlace(tabId);
  if (place === null) {
    return failure('busy');
  }
  try {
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

function handle(message) {
  switch (message.type) {
    case 'logins':
      return listLogins(message.tabId);
    case 'unlock':
      return unlock(message.tabId, message.db);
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

// The content script, in the top frame of a tab showing an http or https page.
// It has nothing to ask: it only says its answer may have changed, and the
// badge is worked out from what the browser and kpa say.
function isContentScript(sender) {
  return sender.id === chrome.runtime.id
    && Boolean(sender.tab)
    && sender.frameId === 0
    && /^https?:\/\//.test(sender.url || '');
}

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (isContentScript(sender)) {
    if (message && message.type === 'refresh-badge') {
      refreshBadge(sender.tab.id);
    }
    return false;
  }
  if (!isPopup(sender)) {
    return false;
  }
  handle(message).then(sendResponse);
  // The answer comes later. If the popup has gone by then, the browser drops
  // it, and the request has run to its end all the same.
  return true;
});

chrome.runtime.onConnect.addListener(onRelayConnect);
chrome.runtime.onStartup.addListener(syncContentScripts);
chrome.runtime.onInstalled.addListener(syncContentScripts);
chrome.permissions.onAdded.addListener(syncContentScripts);
chrome.permissions.onRemoved.addListener(syncContentScripts);
chrome.storage.onChanged.addListener((changes, area) => {
  if (area === 'local' && ('badge' in changes || 'passkeys' in changes)) {
    syncContentScripts();
  }
});
