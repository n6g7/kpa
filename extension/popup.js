// The popup: what kpa has for the tab's page, an Unlock line for each locked
// database, and the pick of a line, which fills the page or unlocks the
// database. Everything kpa or the browser says goes into the page as text,
// never as markup.
//
// The popup takes the keyboard, and the focus is in the list or in the search
// field. In the list the first line a pick can act on is selected, Enter picks
// the selected one, the arrow keys move the selection, 1 to 9 pick the line of
// that number (the Unlock lines are numbered on from the logins), `/` or the
// up arrow on the first line goes to the search field, where what is typed is
// looked for in every entry, and Esc closes the popup. In the field the keys
// are the text's, Enter picks the selected result, and the down arrow, Tab or
// Esc (not in Firefox, where Esc closes the popup) goes back to the list, with
// the query and its results as they were.
//
// A login the user picked on the tab's previous page, when it filled a username
// and kpa lists it for this page, comes first and is selected, so that Enter
// picks it, with a note saying why it is there.

const statusLine = document.getElementById('status');
const loginList = document.getElementById('logins');
const lockedList = document.getElementById('locked');
const keyList = document.getElementById('key');
const originLine = document.getElementById('origin');
const searchBar = document.getElementById('searchbar');
const searchBox = document.getElementById('search');
const settingsButton = document.getElementById('settings');

// Firefox closes its popup on Esc before the page sees the key, so there Esc
// from the search field can't go back to the list: it closes the popup, as it
// does anywhere, and the hint says so. Only Firefox has `getBrowserInfo`.
document.getElementById('escfield').textContent =
  typeof chrome.runtime.getBrowserInfo === 'function' ? 'close' : 'list';

// A search is answered with at most this many entries.
const SEARCH_LIMIT = 20;

// What a kind of field is called in the popup.
const KIND_NAMES = { username: 'username', password: 'password', totp: 'code' };

// The outline colour of each kind of field the page has, as find.js chose it.
let kindColors = {};

let tabId;
// The origin the logins listed are for, which a pick says it is for, and the
// document, if the browser names it, which a pick is for alone.
let listedOrigin;
let listedDocumentId;
// What the page's logins were listed with, to come back to when a search is
// cleared, and what the find script saw in the page: undefined while it hasn't
// run, null if it couldn't.
let listedAnswer;
let listedPage;
// The lines listed, logins first and then Unlock lines: a login with the kinds
// of field a pick of it fills, or the database an Unlock line unlocks. One of
// them is selected. While a search is shown they are its results.
let rows = [];
let selected;
// Whether a pick is waiting for its answer.
let picking = false;
// Which search was asked last, so that an answer to an earlier one, which can
// come later, is dropped.
let searchSerial = 0;

function element(tag, className, text) {
  const node = document.createElement(tag);
  node.className = className;
  node.textContent = text;
  return node;
}

// Whether `login` is the entry the background says was picked on the previous
// page, if it says any.
const isPrevious = (login, previous) => previous !== undefined
  && login.db === previous.db && login.uuid === previous.uuid;

const isUnlock = (row) => row.unlockDb !== undefined;
const isPickable = (row) => isUnlock(row) || row.kinds.length > 0;

function lineClass(row) {
  return [
    'line',
    isUnlock(row) ? 'unlock' : 'login',
    isPickable(row) ? '' : 'unpickable',
    row === selected ? 'selected' : '',
  ].filter(Boolean).join(' ');
}

function select(row) {
  selected = row;
  rows.forEach((each) => { each.line.className = lineClass(each); });
}

// The number a line shows and is picked by; the tenth line on have none.
const numberOf = (index) => (index < 9 ? String(index + 1) : '');

// What a pick fills, as three squares in fixed slots, username, password and
// code: a slot is filled, in the colour of that kind's outline, when the pick
// fills that kind, and is an empty outline when it doesn't. The slot says which
// kind, whatever the colour; a title and an accessible name say it in words.
function fillSquares(row) {
  const names = row.kinds.map((kind) => KIND_NAMES[kind]);
  const words = names.length > 0 ? `fills ${names.join(', ')}` : 'fills nothing here';
  const fills = element('span', 'fills', '');
  fills.title = words;
  fills.setAttribute('role', 'img');
  fills.setAttribute('aria-label', words);
  for (const kind of Object.keys(KIND_NAMES)) {
    const square = element('span', row.kinds.includes(kind) ? 'sq filled' : 'sq', '');
    square.style.setProperty('--c', kindColors[kind] || 'transparent');
    fills.append(square);
  }
  return fills;
}

// Where a search result belongs: its host, or that it has no URL. A result that
// isn't for this page has a ⚠ before it, and says so in words for a title and
// a screen reader.
function resultUrl(login) {
  const host = login.host || 'no URL';
  if (login.matches_origin) {
    return element('span', 'url', host);
  }
  // The variation selector asks for the plain sign, not an emoji.
  const url = element('span', 'url other', `⚠︎ ${host}`);
  url.title = 'not this site';
  url.setAttribute('aria-label', `not this site: ${host}`);
  return url;
}

// The formats of image the popup draws, and the shape of their base64: a
// `data:` URI is built from an image of the answer only if both hold, and the
// entry shows the key glyph otherwise.
const IMAGE_MIMES = ['image/png', 'image/jpeg', 'image/gif'];
const BASE64 = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;

// The `data:` URI of the custom icon `login` names in the answer's `icons`, or
// null if it names none or what the answer holds for it is not an image to draw.
function imageSource(login, icons) {
  const id = login.icon && login.icon.custom;
  if (typeof id !== 'string' || !icons || !Object.hasOwn(icons, id)) {
    return null;
  }
  const image = icons[id];
  if (!image || !IMAGE_MIMES.includes(image.mime) || typeof image.data !== 'string'
    || image.data === '' || !BASE64.test(image.data)) {
    return null;
  }
  return `data:${image.mime};base64,${image.data}`;
}

const SVG_NS = 'http://www.w3.org/2000/svg';

function svgNode(tag, attributes) {
  const node = document.createElementNS(SVG_NS, tag);
  for (const [name, value] of Object.entries(attributes)) {
    node.setAttribute(name, value);
  }
  return node;
}

// The glyph of a line without a custom icon: Lucide's `key-round` (ISC), in the
// colour of the text around it.
function keyGlyph() {
  const glyph = element('span', 'icon glyph', '');
  const svg = svgNode('svg', { viewBox: '0 0 24 24', 'aria-hidden': 'true' });
  svg.append(
    svgNode('path', { d: 'M2.586 17.414A2 2 0 0 0 2 18.828V21a1 1 0 0 0 1 1h3a1 1 0 0 0 1-1v-1a1 1 0 0 1 1-1h1a1 1 0 0 0 1-1v-1a1 1 0 0 1 1-1h.172a2 2 0 0 0 1.414-.586l.814-.814a6.5 6.5 0 1 0-4-4z' }),
    svgNode('circle', { cx: '16.5', cy: '7.5', r: '.5', fill: 'currentColor' }),
  );
  glyph.append(svg);
  return glyph;
}

// A line's icon: the entry's own image, which the title names, so it has no
// text of its own; or the key.
function iconOf(row) {
  if (!row.image) {
    return keyGlyph();
  }
  const image = document.createElement('img');
  image.className = 'icon';
  image.alt = '';
  image.src = row.image;
  return image;
}

// A match on one row: its number, icon, title and username, for a search result
// where it belongs, its database (when the lines come from more than one), and
// what a pick would fill. A field kpa left out is absent. A login with nothing
// to fill can't be picked.
function loginLine(row, index, showDb) {
  const { login } = row;
  const line = document.createElement('li');
  line.className = lineClass(row);
  line.addEventListener('click', () => pick(row));
  line.append(element('span', 'number', numberOf(index)), iconOf(row));
  const who = element('span', 'who', '');
  if (login.title) {
    who.append(element('span', 'title', login.title));
  }
  if (login.username) {
    who.append(element('span', 'username', login.username));
  }
  if (row.previous) {
    // Short on the line; the whole of it for a hover and a screen reader.
    const note = element('span', 'again', 'last pick');
    note.title = 'picked on the previous page';
    note.setAttribute('role', 'note');
    note.setAttribute('aria-label', 'picked on the previous page');
    who.append(note);
  }
  if (row.fromSearch) {
    who.append(resultUrl(login));
  }
  line.append(who);
  if (showDb) {
    line.append(element('span', 'db', login.db));
  }
  line.append(fillSquares(row));
  return line;
}

function unlockLine(row, index) {
  const line = document.createElement('li');
  line.className = lineClass(row);
  line.addEventListener('click', () => pick(row));
  line.append(element('span', 'number', numberOf(index)), element('span', 'label', `Unlock ${row.unlockDb}`));
  return line;
}

// The kinds of field a pick of this login fills: those the page has a field
// for and the login has a value for.
function fillsOf(login, page) {
  const found = page ? page.fields.map((field) => field.kind) : [];
  return Object.keys(KIND_NAMES).filter((kind) => found.includes(kind) && login.has.includes(kind));
}

// What each outline colour stands for.
function keyLine(field) {
  const line = document.createElement('li');
  const swatch = element('span', 'swatch', '');
  line.style.setProperty('--c', field.color);
  line.append(swatch, element('span', 'kind', KIND_NAMES[field.kind]));
  return line;
}

// Why nothing is outlined, when that is so.
function pageText(page) {
  if (page === null) {
    return "kpa couldn't read this page's fields.";
  }
  if (page.signup) {
    return 'This page looks like a sign-up form: kpa fills nothing here.';
  }
  return 'kpa found no field it can see on this page. If the form is further down, scroll to it and open kpa again.';
}

function versionMismatch(answer) {
  const versions = `kpa speaks version ${answer.v} of the browser protocol, this extension version ${answer.extension_v}`;
  return answer.v > answer.extension_v
    ? `${versions}: update the extension.`
    : `${versions}: update kpa.`;
}

// What a failed answer means for the person looking at the popup. `db` is the
// database an unlock was for.
function failureText(answer, db) {
  switch (answer.error) {
    case 'unsupported_page':
      return 'kpa fills pages on http and https only.';
    case 'no_display':
      return "kpa can't fill here: the browser isn't on the desktop, or the screen is locked.";
    case 'daemon_unreachable':
      return 'kpa is not reachable. Is kpa serve running?';
    case 'host_unavailable':
      return 'The kpa browser host is not installed, or the browser could not start it.' +
        (answer.detail ? ` (${answer.detail})` : '');
    case 'version_mismatch':
      return versionMismatch(answer);
    case 'unlock_in_progress':
      return `The password prompt for ${db} is already open.`;
    case 'prompt_cancelled':
      return `The password prompt for ${db} was dismissed.`;
    case 'wrong_credentials':
      return `${db} did not open with what was entered.`;
    case 'unlock_failed':
      return `${db} could not be unlocked` + (answer.detail ? `: ${answer.detail}` : '.');
    case 'not_found':
      return 'kpa no longer offers that login for this page.';
    case 'field_empty':
      return 'That login has no value for a field this page asks for.';
    case 'locked':
      return 'That database is locked: unlock it to go on.';
    case 'stale':
      return 'That database changed on disk and is locked: unlock it to go on.';
    case 'fill_failed':
      return "kpa couldn't write into this page." + (answer.detail ? ` (${answer.detail})` : '');
    default:
      return `kpa answered ${answer.error}` + (answer.detail ? `: ${answer.detail}` : '.');
  }
}

// Says something under the header. `tone` is what a style can tell it apart by:
// info, warn, error or busy.
function setStatus(text, tone = 'info') {
  statusLine.textContent = text;
  statusLine.className = text ? tone : '';
}

function showError(error) {
  setStatus(`Something went wrong: ${error.message}`, 'error');
}

// The page the popup is for, as its host; plain http is marked.
function showOrigin(origin) {
  const url = origin && new URL(origin);
  originLine.textContent = url ? url.host : '';
  originLine.dataset.scheme = url ? url.protocol.replace(':', '') : '';
}

function showLogins(answer) {
  const page = answer.page || null;
  listedAnswer = answer;
  listedPage = answer.page;
  listedOrigin = answer.origin;
  listedDocumentId = answer.documentId;
  kindColors = Object.fromEntries((page ? page.fields : []).map((field) => [field.kind, field.color]));
  searchBar.hidden = false;
  showOrigin(answer.origin);
  const logins = answer.logins.map((login) => ({
    login,
    kinds: fillsOf(login, page),
    image: imageSource(login, answer.icons),
  }));
  // The login picked on the previous page goes first, if this page can take it.
  const again = logins.findIndex((row) => isPickable(row) && isPrevious(row.login, answer.previous));
  if (again >= 0) {
    logins[again].previous = true;
    logins.unshift(...logins.splice(again, 1));
  }
  rows = [
    ...logins,
    ...answer.locked.map((unlockDb) => ({ unlockDb })),
  ];
  // A database's name is only worth a tag where the lines come from several.
  const databases = new Set([...answer.logins.map((login) => login.db), ...answer.locked]);
  rows.forEach((row, index) => {
    row.line = isUnlock(row) ? unlockLine(row, index) : loginLine(row, index, databases.size > 1);
  });
  select(rows.find(isPickable));
  loginList.replaceChildren(...rows.filter((row) => !isUnlock(row)).map((row) => row.line));
  lockedList.replaceChildren(...rows.filter(isUnlock).map((row) => row.line));
  keyList.replaceChildren(...(page ? page.fields.map(keyLine) : []));
  if (answer.logins.length > 0) {
    if (page && page.fields.length > 0) {
      setStatus('');
    } else {
      setStatus(pageText(page), page === null || page.signup ? 'warn' : 'info');
    }
  } else if (answer.locked.length > 0) {
    setStatus('No login for this site in an unlocked database.');
  } else {
    setStatus('No login for this site.');
  }
}

async function listLogins() {
  const answer = await chrome.runtime.sendMessage({ type: 'logins', tabId });
  if (answer.ok) {
    showLogins(answer);
  } else {
    rows = [];
    selected = undefined;
    listedAnswer = undefined;
    loginList.replaceChildren();
    lockedList.replaceChildren();
    keyList.replaceChildren();
    showOrigin(undefined);
    // kpa can't answer a search either.
    searchBar.hidden = true;
    setStatus(failureText(answer), 'error');
  }
}

// What a search shows in the place of the logins: its results, as many as kpa
// answered with, and under the header how many. If the page has nothing the
// popup can fill, that comes first.
function showResults(query, answer) {
  if (answer.page !== undefined) {
    // The page was looked at for this search: kpa had no login for it before.
    listedPage = answer.page;
    listedDocumentId = answer.documentId;
    kindColors = Object.fromEntries(
      (answer.page ? answer.page.fields : []).map((field) => [field.kind, field.color]),
    );
    keyList.replaceChildren(...(answer.page ? answer.page.fields.map(keyLine) : []));
  }
  const page = listedPage || null;
  rows = answer.results.map((login) => ({
    login,
    kinds: fillsOf(login, page),
    image: imageSource(login, answer.icons),
    fromSearch: true,
  }));
  const databases = new Set(answer.results.map((login) => login.db));
  rows.forEach((row, index) => { row.line = loginLine(row, index, databases.size > 1); });
  select(rows.find(isPickable));
  loginList.replaceChildren(...rows.map((row) => row.line));
  lockedList.replaceChildren();
  if (rows.length === 0) {
    setStatus(`No entry matches “${query}”.`);
  } else if (!page || page.fields.length === 0) {
    setStatus(pageText(page), page === null || page.signup ? 'warn' : 'info');
  } else if (rows.length >= SEARCH_LIMIT) {
    setStatus(`The first ${SEARCH_LIMIT} entries matching “${query}”: type more to narrow them.`);
  } else {
    setStatus(`${rows.length} ${rows.length === 1 ? 'entry matches' : 'entries match'} “${query}”.`);
  }
}

// Looks for what is typed in the search field in every entry; an empty field
// goes back to the page's logins. The page is looked at with the first search
// that finds something, if the logins listing hadn't.
async function search() {
  const query = searchBox.value.trim();
  searchSerial += 1;
  if (query === '') {
    // What a search saw of the page is kept for the next one.
    const seen = listedPage;
    const seenIn = listedDocumentId;
    showLogins(listedAnswer);
    listedPage = seen;
    listedDocumentId = seenIn;
    return;
  }
  const serial = searchSerial;
  const answer = await chrome.runtime.sendMessage({
    type: 'search',
    tabId,
    query,
    lookAtPage: listedPage === undefined,
  });
  if (serial !== searchSerial) {
    return;
  }
  if (answer.ok) {
    showResults(query, answer);
  } else {
    setStatus(failureText(answer), 'error');
  }
}

// The popup's lines again, as they were asked for: the search's results, or
// the page's logins.
function refresh() {
  if (searchBox.value.trim() === '') {
    return listLogins();
  }
  // The page may have changed, and with it what its fields are.
  listedPage = undefined;
  return search();
}

// The unlock's answer comes after kpa's prompt is answered, and the popup may
// be gone by then: the background keeps the request open either way. A popup
// still there lists the database's logins.
async function unlock(db) {
  setStatus(`Waiting for the password prompt for ${db}.`, 'busy');
  const answer = await chrome.runtime.sendMessage({ type: 'unlock', tabId, db });
  if (answer.ok) {
    await listLogins();
  } else {
    setStatus(failureText(answer, db), 'error');
  }
}

// What a fill left alone, and why.
const LEFT_REASONS = {
  gone: 'no longer in the page',
  too_short: 'too short for the value',
  code_length: 'no field for each digit',
};

function leftText(left) {
  const fields = left.map(({ kind, reason }) => `${KIND_NAMES[kind]} field (${LEFT_REASONS[reason]})`);
  return `Not filled: ${fields.join('; ')}.`;
}

// Answers that mean the list is out of date: it is listed again, and the
// reason shown under it.
const OUT_OF_DATE = ['not_found', 'locked', 'stale'];

// A pick of a login: kpa is asked for the kinds the page has fields for, and
// the values go into the page. The popup closes once every value is written;
// otherwise it stays to say what was left alone.
async function fill(row) {
  const answer = await chrome.runtime.sendMessage({
    type: 'fill',
    tabId,
    origin: listedOrigin,
    documentId: listedDocumentId,
    db: row.login.db,
    uuid: row.login.uuid,
    fields: row.kinds,
    // A result of a search needn't be for the page's URL.
    ...(row.fromSearch && { fromSearch: true }),
  });
  // An answer that went well says which kinds were left alone; one that
  // doesn't is no success, whatever it says.
  if (answer.ok && !Array.isArray(answer.left)) {
    setStatus(failureText({ error: 'fill_failed' }), 'error');
  } else if (answer.ok && answer.left.length === 0) {
    window.close();
  } else if (answer.ok) {
    setStatus(leftText(answer.left), 'warn');
  } else if (answer.error === 'origin_changed') {
    await refresh();
  } else if (OUT_OF_DATE.includes(answer.error)) {
    await refresh();
    setStatus(failureText(answer), 'error');
  } else {
    setStatus(failureText(answer), 'error');
  }
}

// A pick: a login is filled, an Unlock line unlocks its database. A pick
// while another waits for its answer is ignored.
async function pick(row) {
  if (picking || !isPickable(row)) {
    return;
  }
  picking = true;
  try {
    await (isUnlock(row) ? unlock(row.unlockDb) : fill(row));
  } catch (error) {
    showError(error);
  } finally {
    picking = false;
  }
}

// Moves the selection to the next line a pick can act on, in a direction.
function moveSelection(step) {
  const pickable = rows.filter(isPickable);
  const next = pickable[pickable.indexOf(selected) + step];
  if (next) {
    select(next);
  }
}

// The keys of the search field: the text's, except those that pick the
// selected result or leave the field for the list. The query and its results
// stay. A key that leaves is kept from the browser, which would close the
// popup on Esc, and from the page's own focus order.
function onFieldKey(event) {
  if (event.key === 'Escape' || event.key === 'ArrowDown' || (event.key === 'Tab' && !event.shiftKey)) {
    event.preventDefault();
    event.stopPropagation();
    searchBox.blur();
  } else if (event.key === 'Enter' && selected) {
    pick(selected);
  }
}

// The keys of the list: the up arrow on its first line goes to the search field
// above it.
function onListKey(event) {
  // The settings button has its own keys (Enter and Space click it); only Esc
  // is the list's.
  if (event.target === settingsButton && event.key !== 'Escape') {
    return;
  }
  const pickable = rows.filter(isPickable);
  if (event.key === 'Escape') {
    event.preventDefault();
    window.close();
  } else if (event.key === '/' && !searchBar.hidden) {
    event.preventDefault();
    searchBox.focus();
  } else if (event.key === 'Enter' && selected) {
    pick(selected);
  } else if (event.key === 'ArrowUp' && !searchBar.hidden && selected === pickable[0]) {
    event.preventDefault();
    searchBox.focus();
  } else if (event.key === 'ArrowDown' || event.key === 'ArrowUp') {
    event.preventDefault();
    moveSelection(event.key === 'ArrowDown' ? 1 : -1);
  } else if (/^[1-9]$/.test(event.key) && rows[Number(event.key) - 1]) {
    pick(rows[Number(event.key) - 1]);
  }
}

document.addEventListener('keydown', (event) => {
  if (event.target === searchBox) {
    onFieldKey(event);
  } else {
    onListKey(event);
  }
});

// The settings button opens the extension's options page, then closes the
// popup, which Chromium leaves open.
settingsButton.addEventListener('click', () => {
  chrome.runtime.openOptionsPage().then(() => window.close(), showError);
});

searchBox.addEventListener('input', () => search().catch(showError));

async function start() {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  tabId = tab.id;
  await listLogins();
}

start().catch(showError);
